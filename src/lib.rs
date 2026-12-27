//! An OAuth 2.1 authorization server for Laravel for Rust applications, as the Model Context Protocol asks for: an
//! agent connects to the application's MCP server, the person signs in and agrees in the browser, and nobody copies
//! a token.
//!
//! This is a community package. It is not made, maintained or endorsed by Laravel.
//!
//! Early and moving with Laravel for Rust (0.x). A minor version can break your code; every break is listed in the
//! [CHANGELOG] with the steps to upgrade. Security fixes go to the latest minor version: report a vulnerability
//! privately as described in [SECURITY.md].
//!
//! [CHANGELOG]: https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/CHANGELOG.md
//! [SECURITY.md]: https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/SECURITY.md
//!
//! The tokens it issues are API tokens of `laravel-rust-api-tokens`, bound to one resource and working for an hour:
//! whatever checks API tokens checks them too. On top come the clients, the consent page, the codes with PKCE, the
//! refresh tokens that rotate on every use, and the page where people end what they allowed.
//!
//! Clients name themselves in one of three ways: by the HTTPS URL of a metadata document they publish (Client ID
//! Metadata Document, which MCP prefers), as public clients the application registers, or as confidential clients
//! acting for a holder of their own, such as a service account, which get tokens with their secret and no browser.
//! There is no open registration.
//!
//! The sections below set the package up step by step and then say what it does, in detail.
//!
#![doc = include_str!("../docs/guide.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(
    missing_docs,
    missing_debug_implementations,
    clippy::clone_on_ref_ptr,
    clippy::missing_errors_doc,
    clippy::must_use_candidate
)]

mod assertion;
mod attempt;
mod authorize;
mod client;
mod commands;
pub mod connections;
mod document;
pub mod endpoints;
mod error;
pub mod events;
mod grant;
mod holders;
mod listeners;
mod menu;
mod messages;
mod pkce;
mod scope;
mod secret;
mod settings;
mod switch;
#[cfg(feature = "ui")]
mod ui;

use laravel::auth::{Authenticatable, Authenticate};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;
use laravel::prelude::*;
use laravel_rust_api_tokens::{Ability, HasApiTokens};
use laravel_rust_support::TrustedHosts;

pub use authorize::{Approval, Refusal, destroy as refuse, show as authorize, store as approve};
pub use client::{Client, ClientKind, NewClient, PendingClient};
pub use connections::{Connection, connections_of, disconnect};
pub use grant::{Grant, prune};
pub use menu::{MenuItem, menu};
pub use messages::{
    CLIENT_NAME_INVALID, REDIRECT_URI_INVALID, REDIRECT_URIS_REQUIRED, SCOPES_REQUIRED, TOO_MANY_GRANTS,
};
pub use secret::PlainSecret;
pub use switch::authorization_server;
#[cfg(feature = "ui")]
pub use ui::assert_ui_current;

use crate::holders::Holders;
use crate::settings::Settings;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package's tables, its commands, the holders it issues tokens for and the application's choices;
/// add it in the app's `with_providers`, after the provider of the API tokens.
///
/// ```no_run
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
/// # use laravel_rust_oauth::OAuthServiceProvider;
/// # fn main() {
/// # laravel::Application::configure().with_providers(|providers| {
/// providers.add(
///     OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
///         .scopes(laravel_rust_mcp_access::abilities::<Area>())
///         .service_accounts::<ServiceAccount>(),
/// );
/// # });
/// # }
/// ```
#[derive(Debug)]
pub struct OAuthServiceProvider {
    settings: Settings,
    holders: Holders,
}

impl OAuthServiceProvider {
    /// The provider for an application whose people are `U`, issuing tokens for the one resource `resource` names,
    /// such as the URL of its MCP endpoint. It is asked for when needed, with the server's issuer for the request:
    /// `APP_URL`, or a host the application [trusts](Self::trust_hosts), without a trailing slash, so the resource can
    /// be under the same host.
    #[must_use]
    pub fn new<U: HasApiTokens + Authenticatable>(resource: fn(&str) -> String) -> Self {
        Self {
            settings: Settings::new(resource),
            holders: Holders::of::<U>(),
        }
    }

    /// The scopes a client may ask for, in the order the consent page shows them: abilities of the API tokens. A
    /// client gets only those its holder may give, as for every token.
    #[must_use]
    pub fn scopes(mut self, scopes: impl IntoIterator<Item = Ability>) -> Self {
        self.settings.scopes = scopes.into_iter().collect();
        self
    }

    /// Is also an issuer of its own under each of `hosts`, written as for the framework's `trust_hosts`: a name such as
    /// `shop.example.com`, `*.example.com` for every subdomain of `example.com`, or `*` for every host. A port is left
    /// out; a name outside ASCII is written in Punycode, as clients send it; an IPv6 address counts with or without its
    /// brackets, and the issuer writes it with them.
    ///
    /// Unless set, the issuer is `APP_URL`, whatever host a request names. A request for a trusted host gets that host
    /// as its issuer, with `APP_URL`'s scheme, in lower case and without a dot at its end, and the
    /// [resource](Self::new) under it; for any other host, `APP_URL`'s. Name `*` only when something before the server
    /// turns every other host away, as the identification of a tenant does with a host no tenant has: otherwise anyone
    /// who sends another `Host` has the server describe itself as that host.
    #[must_use]
    pub fn trust_hosts(mut self, hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.settings.trusted_hosts = TrustedHosts::new(hosts);
        self
    }

    /// Lets confidential clients act for holders of `S`, such as service accounts, which get tokens with their secret
    /// and no browser (`client_credentials`). Without it, only people's consent gives tokens.
    #[must_use]
    pub fn service_accounts<S: HasApiTokens>(mut self) -> Self {
        self.holders = self.holders.with_services::<S>();
        self
    }

    /// How many minutes an access token works: 60 unless set, at most a day.
    #[must_use]
    pub fn access_token_minutes(mut self, minutes: u32) -> Self {
        self.settings.access_token_minutes = minutes;
        self
    }

    /// How many days a refresh token works without being used: 30 unless set, at most as long as a grant.
    #[must_use]
    pub fn refresh_token_idle_days(mut self, days: u16) -> Self {
        self.settings.refresh_token_idle_days = days;
        self
    }

    /// How many days a grant lasts at most, however often it is refreshed: 90 unless set. Then the person agrees
    /// again.
    #[must_use]
    pub fn grant_days(mut self, days: u16) -> Self {
        self.settings.grant_days = days;
        self
    }

    /// How many agents a person may have connected at once: 20 unless set. They don't count towards the holder's
    /// API tokens.
    #[must_use]
    pub fn max_grants_per_holder(mut self, grants: u64) -> Self {
        self.settings.max_grants_per_holder = grants;
        self
    }

    /// How many requests one address may send to the token and the revocation endpoints a minute, an IPv6 one by its
    /// /64: 30 unless set. Every request counts, before anything is looked up. Agents that run on a provider's servers,
    /// such as the connectors of a chat assistant, reach the application from a few addresses for all of its people:
    /// raise it when they get `429`.
    #[must_use]
    pub fn client_requests_per_minute(mut self, requests: u32) -> Self {
        self.settings.client_requests_per_minute = requests;
        self
    }

    /// Keep a client that described itself by a document for `age` without a grant; 24 hours unless set. Its row only
    /// keeps the document, fetched again on its next request anyway. The package deletes older ones every day with
    /// `oauth:prune`.
    #[must_use]
    pub fn keep_unused_clients_for(mut self, age: impl Into<laravel::time::ExactDuration>) -> Self {
        self.settings.keep_unused_clients_for = *age.into();
        self
    }

    /// Delete what can't be used any more every day at `time`, `HH:MM` in UTC; 03:29 unless set. The package
    /// schedules `oauth:prune` itself, on one runner. An invalid time keeps the application from starting.
    #[must_use]
    pub fn prune_daily_at(mut self, time: impl Into<String>) -> Self {
        self.settings.prune_at = time.into();
        self
    }
}

impl ServiceProvider for OAuthServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.translations(laravel::embed!("lang"));
        app.discover(env!("CARGO_CRATE_NAME"));
        app.instance(self.settings.clone());
        app.instance(self.holders);
        app.schedule()
            .command("oauth:prune")
            .daily_at(&self.settings.prune_at)
            .on_one_runner();
    }

    fn boot(&self, _app: &Container) -> impl Future<Output = laravel::Result<()>> + Send {
        std::future::ready(self.settings.check())
    }
}

/// The routes people use in the browser.
///
/// The consent page at `/oauth/authorize` and the page of their connected agents at `/oauth/connections`, answering
/// while [`authorization_server`] is on. They bring the framework's `Authenticate` with them, so whoever isn't
/// signed in signs in first and comes back. Mount them among the application's web routes:
///
/// ```no_run
/// # fn web(route: &mut laravel::routing::Router) {
/// route.group(laravel_rust_oauth::routes);
/// # }
/// ```
pub fn routes(route: &mut Router) {
    route
        .middleware(switch::while_switched_on())
        .middleware(Authenticate)
        .group(|route| {
            route.get("/oauth/authorize", authorize::show);
            route.post("/oauth/authorize", authorize::store);
            route.delete("/oauth/authorize", authorize::destroy);
            route.get("/oauth/connections", connections::index);
            route.delete("/oauth/connections/{grant}", connections::destroy);
        });
}

/// The routes clients call without a browser.
///
/// The server's metadata at `/.well-known/oauth-authorization-server`, the token endpoint at `/oauth/token` and
/// revocation at `/oauth/revoke`, answering while [`authorization_server`] is on. Mount them at the root, without a
/// session or CSRF check, such as among the API routes without a prefix:
///
/// ```no_run
/// # fn api(route: &mut laravel::routing::Router) {
/// route.group(laravel_rust_oauth::client_routes);
/// # }
/// ```
///
/// They are open on purpose: a client proves itself on every request with its credentials, a code or a refresh token
/// (RFC 6749, section 2.3), and no session would know it. The token and revocation endpoints take 30 requests a minute
/// per address, each counted before anything is looked up.
pub fn client_routes(route: &mut Router) {
    route.middleware(switch::while_switched_on()).group(|route| {
        route.get("/.well-known/oauth-authorization-server", endpoints::metadata);
        route
            .post("/oauth/token", endpoints::token)
            .middleware(Throttle::per_minute(120).bucket("oauth"));
        route
            .post("/oauth/revoke", endpoints::revoke)
            .middleware(Throttle::per_minute(120).bucket("oauth"));
    });
}

// The README's examples need an application, so they compile without running.
#[doc = include_str!("../docs/readme-examples.md")]
#[cfg(doctest)]
struct ReadmeExamples;
