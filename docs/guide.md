# Requirements

- Rust 1.99 or newer
- `laravel-rust` 0.7 with a database driver and the `features` table (`laravel::feature::table!()`); the tests run on
  PostgreSQL, MySQL 8.4, MariaDB 11.8 and SQLite
- `laravel-rust-api-tokens` 0.11, whose provider you register too: the package issues its tokens
- For an MCP endpoint, `laravel-rust-mcp-access` 0.16: its endpoint is the resource, its areas are the scopes
- `APP_URL` set to the address agents reach the application at, without a path: the issuer and the resource are under
  it, and the metadata are at `/.well-known/oauth-authorization-server` of its host, unless a request names a host you
  [trust](#several-hosts)
- With `ui`: `laravel-rust-wayfinder` 0.6 in the application, its provider registered, for the pages' types

| Feature | Default | What it does |
| --- | --- | --- |
| `ui` | no | The consent page, its error page and the page of connected agents, rendered with Inertia, their props typed in Rust for `wayfinder:generate`, and `laravel oauth:ui`. Without it the same routes answer JSON. |
| `typescript` | no | `ts_rs::TS` for the types the routes answer with, prefixed `Oauth`, for an application that writes its own pages against the JSON. `ui` brings it along. |

# 1. Install

```sh
cargo add laravel-rust-oauth --features ui
cargo add laravel-rust-mcp-access laravel-rust-api-tokens schemars
```

With `ui`, the pages come once the provider is registered (end of step 2). Without Inertia, leave out `ui` and
`laravel oauth:ui`: `cargo add laravel-rust-oauth`, with `typescript` if your own pages are written in TypeScript. The
same routes answer JSON then. `GET /oauth/authorize` with the agent's query answers the request as the consent page
would show it, with its `authorization`; your page sends `{"authorization": …, "scopes": [the names kept]}` to
`POST /oauth/authorize` and gets `{"redirect_to": …}`, where the browser goes next, or `DELETE /oauth/authorize` with
the same `authorization` to refuse.

# 2. Register the provider

After the provider of the API tokens, with the resource the tokens are for and the scopes an agent may ask for. With
[laravel-rust-mcp-access](https://github.com/bastianhenneberg/laravel-rust-mcp-access), the resource is its endpoint and
the scopes are its areas and `mcp:write`; register its provider before this one, with `.authorized_here()` (see
[4.](#4-mount-the-routes)):

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
# use laravel_rust_oauth::OAuthServiceProvider;
# fn main() {
# laravel::Application::configure().with_providers(|providers| {
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(), // only if you have confidential clients
);
# });
# }
```

| Method | Default |
| --- | --- |
| `access_token_minutes(m)` | 60, at most a day |
| `refresh_token_idle_days(d)` | 30, at most as long as a grant |
| `grant_days(d)` | 90: then the person agrees again |
| `max_grants_per_holder(n)` | 20 agents a person may connect at once |
| `client_requests_per_minute(n)` | 30 requests one address sends to the token and revocation endpoints |
| `trust_hosts([...])` | none: the issuer is `APP_URL` under every host (see [Several hosts](#several-hosts)) |

Agents that run on a provider's servers, such as the connectors of ChatGPT or Claude, reach your application from a few
addresses for all of its people, and their refreshes count as well: raise `client_requests_per_minute` when they get
`429`, up to 120. Past that the routes' own limit answers first: 120 requests a minute per address, the token and the
revocation endpoints together.

## Several hosts

An application that answers under hosts of its own besides `APP_URL`'s, such as one per tenant, names them as for the
framework's `trust_hosts`: a name, `*.` and a name for its subdomains, or `*` for every host. A port is left out, and a
name outside ASCII is written in Punycode (`xn--…`).

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
# use laravel_rust_oauth::OAuthServiceProvider;
# fn main() {
# let _ =
OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
    .trust_hosts(["*.tenants.example.com", "shop.example.org"])
# ;
# }
```

A request for one of them speaks as a server of its own: its issuer is that host with `APP_URL`'s scheme, in lower case,
without a dot at its end and with a port only when it isn't the scheme's own, so a host has exactly one issuer; the
resource is the one `new` makes of that issuer, and the metadata name the endpoints under it. Behind a proxy the
framework trusts (`trust_proxies`), the host it forwards counts, checked the same way. Every other host gets `APP_URL`'s
issuer and resource.

> [!WARNING]
> Name `*` only when something before the server has turned every other host away, as
[laravel-rust-multi-tenant](https://crates.io/crates/laravel-rust-multi-tenant) does with a host no tenant has.
Otherwise anyone who sends another `Host` has the server describe itself as that host, an attack on the `Host` header.

Where the server's tables are, the package doesn't decide: with a database per tenant, its clients, grants and tokens
are the tenant's.

With `ui`, run `laravel oauth:ui` now, then `laravel wayfinder:generate` (see [The pages](#the-pages)). The pages are
built from your [shadcn/ui](https://ui.shadcn.com) components `alert`, `badge`, `button`, `checkbox`, `dialog` and
`field`. While one is missing, the command writes nothing and names the ones to add.

# 3. Migrate

```sh
laravel migrate
```

Four tables: `oauth_clients`, `oauth_grants`, `oauth_authorization_codes` and `oauth_refresh_tokens`. Run it again after
updating the package: 0.5 adds two columns to `oauth_clients`, where an agent's keys are and whether it must sign. The
package deletes what can't be used any more every day at 03:29 UTC with `oauth:prune`, which it schedules itself on one
runner, and with it clients that described themselves by a document and stayed unused for 24 hours; set
`.prune_daily_at("02:45")` and `.keep_unused_clients_for(2.days())` on the provider for others.

# 4. Mount the routes

The pages need a signed-in person and bring `Authenticate` with them, so whoever isn't signed in signs in first and
comes back; the endpoints for agents need neither a session nor a CSRF token and live at the root:

```rust,no_run
# mod routes {
#     pub mod api {
#         pub fn routes(_route: &mut laravel::routing::Router) {}
#     }
# }
# laravel::Application::configure().with_routing(|routing, _| {
routing.web(|route| route.group(laravel_rust_oauth::routes));
// The endpoints for agents live at the root, as RFC 8414 asks; your own API keeps its prefix.
routing
    .api(|route| {
        route.group(laravel_rust_oauth::client_routes);
        route.prefix("/api").group(routes::api::routes);
    })
    .api_prefix("");
# });
```

| Route | What it is |
| --- | --- |
| `GET /.well-known/oauth-authorization-server` | The server's metadata (RFC 8414) |
| `GET, POST, DELETE /oauth/authorize` | The consent page, allowing and refusing |
| `POST /oauth/token` | Tokens for a code, a refresh token or client credentials |
| `POST /oauth/revoke` | An agent ends its grant (RFC 7009) |
| `GET /oauth/connections`, `DELETE /oauth/connections/{grant}` | The page of connected agents |

The MCP endpoint names this server in its metadata (RFC 9728) and in `WWW-Authenticate`, so an agent finds it on its
own: with laravel-rust-mcp-access, `.authorized_here()` on `McpAccessServiceProvider` (or `authorized_by(issuer)` for an
authorization server elsewhere).

# 5. What only your application knows

Who may give which scope is what `HasApiTokens::may_grant` of your holders answers, as for every API token. Which agents
may connect is up to you: those that publish a metadata document always may; others you register:

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# use laravel_rust_oauth::Client;
# async fn register(account: ServiceAccount) -> laravel::Result<()> {
let new = Client::public("Inspector", ["http://localhost/oauth/callback"]).await?;
let service = Client::acting_for(&account, "Nightly import")?.await?; // service.secret, shown once
let theirs = Client::acting_for_holder(&account).await?; // check `client.is_acting_for(&account)` before changing one
Client::remove_acting_for_holder(&account).await?; // all of them at once, the same queries for one as for many
# Ok(())
# }
# fn main() {}
```

A client isn't tied to its holder by a foreign key. Where a holder can be deleted while a client for it is made, make
the client in a transaction that locks the holder first, as deleting it does, and find it gone instead of leaving a
client nobody owns, which gets no token:

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# use laravel::db;
# use laravel::prelude::*;
# use laravel_rust_oauth::Client;
# async fn register(id: i64) -> laravel::Result<()> {
let service = db::transaction(async |_| {
    let account = ServiceAccount::query().lock_for_update().find_or_fail(id).await?;

    Client::acting_for(&account, "Nightly import")?.await
})
.await?;
# Ok(())
# }
# fn main() {}
```

or with `laravel oauth:client`, `oauth:client "Nightly import" --acting-for service_account:7`, `oauth:clients`,
`oauth:rotate-secret` and `oauth:delete-client`.

With laravel-rust-mcp-access, two things make the consent page offer what the token form offers:

- Answer `may_grant` with `laravel_rust_mcp_access::may_grant`, which gives an area only to who reaches it: mcp-access
  asks both, this package only `may_grant`.
- Share the translation of "Change things through MCP" with your pages, the label of the `mcp:write` scope.

# 6. Switch it on

The server answers while the feature flag `oauth` is on, which it is by default. Off, it is gone: every route for
agents, the consent page and the page of connected agents answer 404, and `menu()` lists nothing. Clients and grants
stay, and are there again once it is on. Tokens already issued are API tokens and work until they expire; revoke them as
API tokens to end them sooner.

```rust,no_run
# async fn switch_off() -> laravel::Result<()> {
laravel::feature::deactivate(laravel_rust_oauth::authorization_server).await?;
# Ok(())
# }
```

`laravel feature:purge` without names deletes the stored value of every flag, this one's too. The flag is then back at
its default, so a server that was switched off answers again. To clean up in a deployment, run
`laravel feature:purge --except-defined`, which deletes only the flags the application no longer defines, or keep this
one with `--except oauth`.

`laravel_rust_oauth::menu().await?` lists the page of connected agents for your menu, with its label key, link and flag,
and nothing while the server is off.

# From an agent to the MCP endpoint

With laravel-rust-mcp-access, a service account's client gets a token with its secret and calls the endpoint with it; an
agent such as Claude Code does the same through the browser by itself:

```sh
laravel oauth:client "Nightly import" --acting-for service_account:7   # shows the client_id and, once, the secret
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d resource=https://app.example.com/mcp \
    https://app.example.com/oauth/token                                # {"access_token": …, "expires_in": 3600, …}
curl -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Accept: application/json, text/event-stream' \
    -H 'Content-Type: application/json' -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}' \
    https://app.example.com/mcp
```

The token reaches what the service account may give, or the scopes the request names with `scope`.

# The pages

`laravel oauth:ui` writes them to `resources/js/pages/vendor/oauth` and `resources/js/vendor/oauth`. Render them inside
`<OAuthUi DataTable={…} Logo={…}>`, and frame `vendor/oauth/authorize/Show` and `vendor/oauth/authorize/Error` as your
sign-in pages, without the app's navigation. A test keeps them current:

```rust,no_run
# #[cfg(feature = "ui")]
# mod example {
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_oauth::assert_ui_current("resources/js");
}
# }
# fn main() {}
```

The pages read their props from `@/wayfinder/pages`, which `laravel wayfinder:generate` writes from the package's Rust
types; their names begin with `Oauth`.

# Events

`ClientRegistered`, `ClientSecretRotated`, `ClientDeleted`, `AccessGranted` and `GrantRevoked` with the reason,
dispatched inside the transaction that makes the change. None carries a secret, a code or a token. An exchange, a token
request, a refresh or the end of a grant (`Grant::revoke`, `disconnect` and the page) starts again when the database
ends it for a conflict, such as a deadlock: a listener that acts in the transaction, of `TokensRevoked` too, then runs
once more, and what it wrote there is undone with the attempt before. What it did outside the database, such as a mail
sent or a request to another service, isn't undone: do such things in a listener without `at_dispatch`, which runs after
the commit.

# A new password

The package doesn't hear of password changes; it asks the holder. A holder's `tokens_valid_since` from
`laravel-rust-api-tokens`, such as the moment of its last new password, ends every grant given before it: its access
token is refused on the next request, its refresh token gets `invalid_grant` and ends the grant (`GrantRevoked` with
`CredentialsChanged`, RFC 9700 §4.14.2), and a code given before it is worth no token. Such a grant is no longer listed
among the connected agents, on their page and by `connections_of`, and doesn't count towards `max_grants_per_holder`. A
new consent afterwards works as before. The check is made whenever a token is issued or used, so it holds however the
grant survived the change, such as through a build of your application without this package. Clients acting on their own
prove themselves with their secret on every request, so a grant of theirs is checked as given at that moment.

Revoking the person's tokens when the password changes, with a listener for `PasswordChanged` of
`laravel-rust-authentication` that calls `user.revoke_tokens()`, still ends their grants at once and tidies them away;
the [guide of laravel-rust-api-tokens](https://docs.rs/laravel-rust-api-tokens) has both.

A consent, an exchange, a refresh and a client's own token request each hold their holder first in their transaction,
with `hold_token_holder` of `laravel-rust-api-tokens`, before the code, the grant or the client. A new password that
comes at that very moment then waits for the token, and ends it with its grant, or comes first, and the request finds
the holder changed. Implement `hold_token_holder` with the row locked, on the user and on the service account, as that
guide shows; by default it locks nothing. Whatever writes the moment `tokens_valid_since` returns reads the clock only
once it holds the holder's row: a moment read before waiting for a code or a token comes before it, and the grant lives
on, also where the person's tokens are revoked, as a code not yet exchanged isn't one of them.

# Deleting a holder

Clients, grants and authorization codes keep their holder's kind and key, as tokens do. Where a holder is deleted, hold
its row and then call `forget_token_holder()` from `laravel-rust-api-tokens` in the same transaction: the grants the
holder gave end (`GrantRevoked` with the reason `HolderDeleted`), the clients acting for it are removed
(`ClientDeleted`), and its codes not yet exchanged are deleted.

To remove a holder's clients without deleting the holder, call `Client::remove_acting_for_holder`: it removes them all
in one transaction, as `forget_token_holder()` does, with the same queries for one client as for many, where `remove`
on each costs queries per client. Each grant given to them still ends on its own, so a grant costs its queries either
way. The clients go by key, not one model at a time: listen to `ClientDeleted`, not to the framework's
`Deleted<Client>`.

# Translations

The wording of the pages is in `vendor/oauth/i18n.ts`, English and German; override any of it under the same key in your
shared translations.

The package's errors of registering and consenting are English sentences and come with a German translation, which the
framework uses while the current language is German: `APP_LOCALE=de`, or `lang::set_locale("de")` for a request. For
another language, or your own wording, add the English text to your application's `lang/<locale>.json`; your file wins
over the package's:

```json
{
    "Choose at least one permission.": "Wähle mindestens eine Berechtigung."
}
```

[`lang/de.json`](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/lang/de.json) lists every text
there is to translate.

The errors of the token endpoint are OAuth's codes, for programs.

# Updating

After `cargo update`, run `laravel oauth:ui` with `ui`, so the pages in `resources/js` match the new version;
`assert_ui_current` fails until you do, and `laravel migrate`, as a new version may bring a migration. A new minor
version can change what your code uses: the
[CHANGELOG](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/CHANGELOG.md) says under **Upgrading** what
to do.

# Limitations

- **One resource.** Tokens are for one resource, such as the MCP endpoint.
- **No open registration.** Dynamic client registration (RFC 7591) isn't offered: MCP prefers metadata documents, and
  anyone could register a client otherwise.
- **`private_key_jwt` only for metadata documents.** Clients you register authenticate with `client_secret_basic` or
  `client_secret_post`. A document's keys come from its `jwks_uri`; keys written into the document (`jwks`) aren't read,
  so such a document needs `none` as well. Replays are caught through the cache: give the application a cache every
  server shares, such as the database or Redis. Where an agent's keys are and whether it must sign is read from its
  document when a person connects it; an agent that changes its document keeps what it said before for its tokens until
  it is connected again.
- **Opaque tokens.** No JWT: the resource asks the database, which ends a token the moment it is revoked.
- **Step-up is the resource's.** This server gives what the person allows and nothing more. A resource that wants more
  answers `insufficient_scope` with the scope it needs, as laravel-rust-mcp-access does for a tool that writes; the
  agent asks the person again, here.
- **The agents' limit holds per database.** A code is exchanged under an advisory lock for the person on PostgreSQL and
  a lock on the person's grants, their tokens first, and the gap after them on MySQL and MariaDB, with their default
  isolation levels; SQLite writes one transaction at a time. An exchange the database ends for a conflict with another
  at the same time (a deadlock, a serialization failure, a lock waited for in vain, a row changed since it was read, or
  a busy SQLite database) is tried up to three times in all, and then answers `503` `temporarily_unavailable` with
  `Retry-After`; so are a token request and a refresh.
- **One lock order.** Every change of a grant locks its access token first, then its refresh tokens, the grant and its
  client, as revoking a token and deleting its holder do: a token request at the same moment as either waits instead of
  deadlocking. An exchange locks its code before all of them, and so does removing a client with the client's unused
  codes. A used code comes last, as the end of its grant clears its reference to it: one sent again ends its grant
  without holding the code. Removing clients or giving one a new secret starts again when a token request replaced a
  grant's token while it waited, as that token would be locked after the grant. On MySQL and MariaDB a deletion that
  locks a token through its holder can still meet a request that locked it by its key; the database ends one of them. A
  grant that ends looks for its token first; where cleaning up took it and it was the newest of all, they lock the end
  of the table instead, where an exchange stores its own token, and end one of the two as well. A token request and the
  end of a grant start again by themselves, up to three times in all, and so do removing clients and giving one a new
  secret: deleting a person takes their tokens before their unused codes, removing a client the other way round, so when
  the person has an unused code for that very client, the two can deadlock, on PostgreSQL too. A transaction of yours
  around any of these and the one in which your application deletes a holder are yours to repeat:
  `db::transaction_with_attempts(3, …)`.
- **Requests wait in the session.** At most ten wait at once, each half an hour. As the session is written back whole
  after every request, two tabs opening the consent page in the same moment may lose one of their requests; the person
  starts the sign-in again. A page sent twice at the same moment gives one code, through the cache: with several
  servers, give the application a cache they share.
- **Addresses that hide another network.** Documents and keys are fetched only from global addresses, and an IPv4
  address inside NAT64's well-known prefix or 6to4 decides for itself. A NAT64 prefix of the network operator's own
  looks like any global address: where the server reaches IPv4 through one, its own IPv4 network stays reachable that
  way.
- **The switch holds `true` or `false`.** The framework counts any other value stored for `oauth` in the `features`
  table as on, and replaces one that isn't JSON with the default, on. Change the switch only through the package or
  `laravel::feature`, never by hand in the table.
