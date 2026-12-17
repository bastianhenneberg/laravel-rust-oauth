# Laravel Rust OAuth

An agent such as Claude Code connects to your application's MCP server, the person signs in and agrees in the browser, and nobody copies a token.

An OAuth 2.1 authorization server for [Laravel for Rust](https://laravel.com/rust/docs) applications, as the [Model Context Protocol's authorization](https://modelcontextprotocol.io/specification/draft/basic/authorization) asks for it, in the spirit of [Laravel Passport](https://laravel.com/docs/passport).

This is a community package. It is not made, maintained or endorsed by Laravel. Deutsch: [README.de.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/README.de.md).

**Early release.** This package is young, and its API may still change before 1.0. Versions follow semver: a change that breaks your code comes with a new minor version (0.x) and a note in CHANGELOG.md. It is already in use in a real application. Report vulnerabilities privately as described in [SECURITY.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/SECURITY.md).

```rust
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(),
);

routing.api(|route| route.group(laravel_rust_oauth::client_routes)).api_prefix("");
routing.web(|route| route.group(laravel_rust_oauth::routes));
```

- **The tokens are API tokens.** An access token is a token of [laravel-rust-api-tokens](https://github.com/bastianhenneberg/laravel-rust-api-tokens), bound to the one resource it was asked for and working for an hour: whatever checks API tokens checks it, with the same abilities, the same rate limits and the same revocation. Agents don't count towards a person's personal tokens; they have a limit of their own, 20 unless you choose another.
- **No open registration.** Agents name themselves by the HTTPS URL of a metadata document they publish ([Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), the way MCP prefers), or you register them. Nobody can create clients by asking. Such an agent signs in without a secret: its document lists `none` among its `token_endpoint_auth_methods_supported`, or, without that list, names `none` or no `token_endpoint_auth_method`. A document that offers a shared secret is refused.
- **Signed assertions (`private_key_jwt`).** An agent whose document offers `private_key_jwt` and names its keys by an HTTPS `jwks_uri` proves itself with a JWT it signs (RFC 7523), as ChatGPT does. RS256, PS256, ES256 and EdDSA are checked with [aws-lc-rs](https://crates.io/crates/aws-lc-rs), the framework's own crypto provider; `none` and shared-key algorithms never. The assertion's `aud` is this server's issuer alone (RFC 10070), it lives at most five minutes, its `iss` and `sub` are the agent, and its `jti` works once. A header's `typ`, if there is one, names a JWT or a client assertion (`client-authentication+jwt`), never another kind of token such as an access token. The assertion names its key by `kid`, unless the set holds a single key for its algorithm. An agent that offers only `private_key_jwt` must sign every request to the token and revocation endpoints; one that offers `none` as well may leave the assertion out, but one it sends must hold.
- **PKCE, exact addresses, the issuer.** S256 only; redirect URIs compared exactly, a loopback address on any port (RFC 8252); every answer carries `iss` (RFC 9207). A request whose agent or address can't be trusted is answered on the page and sent nowhere.
- **Codes and refresh tokens work once.** A code lives a minute. A refresh token is replaced with every use, lives 30 days unused, and a grant ends after 90 days. A code or refresh token that comes back ends everything it gave (RFC 9700).
- **Never more than the person.** The consent page offers only what the person may give, and every refresh asks again. A request is answered once, even when its page is sent twice at the same moment, and the agents a person may connect are counted under a lock for the person when a code is exchanged.
- **Service accounts without a browser.** A confidential client acting for a holder of your own gets tokens with its secret (`client_credentials`), as long as `may_use_tokens` of its holder says yes; otherwise the answer is `unauthorized_client`.
- **Ended at once.** People disconnect an agent on the page of connected agents; revoking its token anywhere ends it too. That includes a new password, once the person's `tokens_valid_since` says when it came (see [A new password](#a-new-password)).
- **Counted guessing.** One client (an IPv6 one by its /64) opens the consent page 60 times an hour and sends 30 requests a minute to the token and revocation endpoints (`client_requests_per_minute`), each counted before anything is looked up, so guesses sent at once can't outrun the count; one person sends the consent form 10 times an hour, whether it allows a request or comes back for a choice to fix. Past that the answer is `429` with `Retry-After`. Each limit allows its number at once and then gives one back as its time passes, so 60 an hour is one every minute after the first 60.
- **One issuer per host you trust.** The server's issuer, the `iss` of every answer and the `aud` a signed assertion must name are `APP_URL`, and under a host you name with `trust_hosts`, such as a tenant's, that host. Any other host a request names gets `APP_URL`'s, so a request under another name of the server can't make it speak for that name.
- **Guarded fetching.** A metadata document is fetched over HTTPS from public addresses only, without redirects or a proxy, at most 5 KiB in 5 seconds, and kept for an hour. An agent's key set the same way, at most 64 KiB, kept as its `Cache-Control` says between five minutes and a day; a key it doesn't know yet fetches the set once more. Every fetch counts, the first and one that fails as well: the key set at one `jwks_uri` is fetched at most once a minute, whatever it answers.

## Requirements

- Rust 1.99 or newer
- `laravel-rust` 0.4 with a database driver and the `features` table (`laravel::feature::table!()`), PostgreSQL tested
- `laravel-rust-api-tokens` 0.7, whose provider you register too: the package issues its tokens
- `APP_URL` set to the address agents reach the application at, without a path: the issuer and the resource are under it, and the metadata are at `/.well-known/oauth-authorization-server` of its host, unless a request names a host you [trust](#several-hosts)
- With `ui`: `laravel-rust-wayfinder` 0.4 in the application, its provider registered, for the pages' types

| Feature | Default | What it does |
| --- | --- | --- |
| `ui` | no | The consent page, its error page and the page of connected agents, rendered with Inertia, their props typed in Rust for `wayfinder:generate`, and `laravel oauth:ui`. Without it the same routes answer JSON. |
| `typescript` | no | `ts_rs::TS` for the types the routes answer with, prefixed `Oauth`, for an application that writes its own pages against the JSON. `ui` brings it along. |

## 1. Install

```sh
cargo add laravel-rust-oauth --features ui
laravel oauth:ui
```

The pages are built from your [shadcn/ui](https://ui.shadcn.com) components `alert`, `badge`, `button`, `checkbox`, `dialog` and `field`. While one is missing, the command writes nothing and names the ones to add.

Without Inertia, leave out `ui` and `laravel oauth:ui`: `cargo add laravel-rust-oauth`, with `typescript` if your own pages are written in TypeScript. The same routes answer JSON then. `GET /oauth/authorize` with the agent's query answers the request as the consent page would show it, with its `authorization`; your page sends `{"authorization": …, "scopes": [the names kept]}` to `POST /oauth/authorize` and gets `{"redirect_to": …}`, where the browser goes next, or `DELETE /oauth/authorize` with the same `authorization` to refuse.

## 2. Register the provider

After the provider of the API tokens, with the resource the tokens are for and the scopes an agent may ask for. With [laravel-rust-mcp-access](https://github.com/bastianhenneberg/laravel-rust-mcp-access), the resource is its endpoint and the scopes are its areas and `mcp:write`:

```rust
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(), // only if you have confidential clients
);
```

| Method | Default |
| --- | --- |
| `access_token_minutes(m)` | 60, at most a day |
| `refresh_token_idle_days(d)` | 30, at most as long as a grant |
| `grant_days(d)` | 90: then the person agrees again |
| `max_grants_per_holder(n)` | 20 agents a person may connect at once |
| `client_requests_per_minute(n)` | 30 requests one address sends to the token and revocation endpoints |
| `trust_hosts([...])` | none: the issuer is `APP_URL` under every host (see [Several hosts](#several-hosts)) |

Agents that run on a provider's servers, such as the connectors of ChatGPT or Claude, reach your application from a few addresses for all of its people, and their refreshes count as well: raise `client_requests_per_minute` when they get `429`.

### Several hosts

An application that answers under hosts of its own besides `APP_URL`'s, such as one per tenant, names them as for the framework's `trust_hosts`: a name, `*.` and a name for its subdomains, or `*` for every host. A port is left out, and a name outside ASCII is written in Punycode (`xn--…`).

```rust
OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
    .trust_hosts(["*.tenants.example.com", "shop.example.org"])
```

A request for one of them speaks as a server of its own: its issuer is that host with `APP_URL`'s scheme, in lower case, without a dot at its end and with a port only when it isn't the scheme's own, so a host has exactly one issuer; the resource is the one `new` makes of that issuer, and the metadata name the endpoints under it. Behind a proxy the framework trusts (`trust_proxies`), the host it forwards counts, checked the same way. Every other host gets `APP_URL`'s issuer and resource.

> [!WARNING]
> Name `*` only when something before the server has turned every other host away, as [laravel-rust-multi-tenant](https://crates.io/crates/laravel-rust-multi-tenant) does with a host no tenant has. Otherwise anyone who sends another `Host` has the server describe itself as that host, an attack on the `Host` header.

Where the server's tables are, the package doesn't decide: with a database per tenant, its clients, grants and tokens are the tenant's.

## 3. Migrate

```sh
laravel migrate
```

Four tables: `oauth_clients`, `oauth_grants`, `oauth_authorization_codes` and `oauth_refresh_tokens`. Run it again after updating the package: 0.5 adds two columns to `oauth_clients`, where an agent's keys are and whether it must sign. The package deletes what can't be used any more every day at 03:29 UTC with `oauth:prune`, which it schedules itself on one runner, and with it clients that described themselves by a document and stayed unused for 24 hours; set `.prune_daily_at("02:45")` and `.keep_unused_clients_for(2.days())` on the provider for others.

## 4. Mount the routes

The pages need a signed-in person and bring `Authenticate` with them, so whoever isn't signed in signs in first and comes back; the endpoints for agents need neither a session nor a CSRF token and live at the root:

```rust
routing.api(|route| route.group(laravel_rust_oauth::client_routes)).api_prefix("");
routing.web(|route| route.group(laravel_rust_oauth::routes));
```

| Route | What it is |
| --- | --- |
| `GET /.well-known/oauth-authorization-server` | The server's metadata (RFC 8414) |
| `GET, POST, DELETE /oauth/authorize` | The consent page, allowing and refusing |
| `POST /oauth/token` | Tokens for a code, a refresh token or client credentials |
| `POST /oauth/revoke` | An agent ends its grant (RFC 7009) |
| `GET /oauth/connections`, `DELETE /oauth/connections/{grant}` | The page of connected agents |

The MCP endpoint names this server in its metadata (RFC 9728) and in `WWW-Authenticate`, so an agent finds it on its own: with laravel-rust-mcp-access, `McpAccessServiceProvider::authorized_by(issuer)`.

## 5. What only your application knows

Who may give which scope is what `HasApiTokens::may_grant` of your holders answers, as for every API token. Which agents may connect is up to you: those that publish a metadata document always may; others you register:

```rust
let new = Client::public("Inspector", ["http://localhost/oauth/callback"]).await?;
let service = Client::acting_for(&account, "Nightly import")?.await?; // service.secret, shown once
let theirs = Client::acting_for_holder(&account).await?; // check `client.is_acting_for(&account)` before changing one
```

or with `laravel oauth:client`, `oauth:client "Nightly import" --acting-for service_account:7`, `oauth:clients`, `oauth:rotate-secret` and `oauth:delete-client`.

With laravel-rust-mcp-access, two things make the consent page offer what the token form offers:

- Answer `may_grant` with `laravel_rust_mcp_access::may_grant`, which gives an area only to who reaches it: mcp-access asks both, this package only `may_grant`.
- Share the translation of `mcp-access.tokens.write` with your pages, the label of the `mcp:write` scope.

## 6. Switch it on

The server answers while the feature flag `oauth` is on, which it is by default. Off, it is gone: every route for agents, the consent page and the page of connected agents answer 404, and `menu()` lists nothing. Clients and grants stay, and are there again once it is on. Tokens already issued are API tokens and work until they expire; revoke them as API tokens to end them sooner.

```rust
laravel::feature::deactivate(laravel_rust_oauth::authorization_server).await?;
```

`laravel_rust_oauth::menu().await?` lists the page of connected agents for your menu, with its label key, link and flag, and nothing while the server is off.

## From an agent to the MCP endpoint

With laravel-rust-mcp-access, a service account's client gets a token with its secret and calls the endpoint with it; an agent such as Claude Code does the same through the browser by itself:

```sh
laravel oauth:client "Nightly import" --acting-for service_account:7   # shows the client_id and, once, the secret
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d resource=https://app.example.com/mcp \
    https://app.example.com/oauth/token                                # {"access_token": …, "expires_in": 3600, …}
curl -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Accept: application/json, text/event-stream' \
    -H 'Content-Type: application/json' -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}' \
    https://app.example.com/mcp
```

The token reaches what the service account may give, or the scopes the request names with `scope`.

## The pages

`laravel oauth:ui` writes them to `resources/js/pages/vendor/oauth` and `resources/js/vendor/oauth`. Render them inside `<OAuthUi DataTable={…} Logo={…}>`, and frame `vendor/oauth/authorize/Show` and `vendor/oauth/authorize/Error` as your sign-in pages, without the app's navigation. A test keeps them current:

```rust
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_oauth::assert_ui_current("resources/js");
}
```

The pages read their props from `@/wayfinder/pages`, which `laravel wayfinder:generate` writes from the package's Rust types; their names begin with `Oauth`.

## Events

`ClientRegistered`, `ClientSecretRotated`, `ClientDeleted`, `AccessGranted` and `GrantRevoked` with the reason, dispatched inside the transaction that makes the change. None carries a secret, a code or a token. An exchange the database ends for a deadlock starts again: a listener that acts in the transaction then runs once more, and what it wrote there is undone with the attempt before. What it did outside the database, such as a mail sent or a request to another service, isn't undone: do such things in a listener without `at_dispatch`, which runs after the commit.

## A new password

The package doesn't hear of password changes; it asks the holder. A holder's `tokens_valid_since` from `laravel-rust-api-tokens`, such as the moment of its last new password, ends every grant given before it: its access token is refused on the next request, its refresh token gets `invalid_grant` and ends the grant (`GrantRevoked` with `CredentialsChanged`, RFC 9700 §4.14.2), and a code given before it is worth no token. Such a grant is no longer listed among the connected agents, on their page and by `connections_of`, and doesn't count towards `max_grants_per_holder`. A new consent afterwards works as before. The check is made whenever a token is issued or used, so it holds however the grant survived the change, such as through a build of your application without this package. Clients acting on their own prove themselves with their secret on every request, so a grant of theirs is checked as given at that moment.

Revoking the person's tokens when the password changes, with a listener for `PasswordChanged` of `laravel-rust-authentication` that calls `user.revoke_tokens()`, still ends their grants at once and tidies them away; the README of [laravel-rust-api-tokens](https://github.com/bastianhenneberg/laravel-rust-api-tokens) has both.

## Deleting a holder

Clients, grants and authorization codes keep their holder's kind and key, as tokens do. Where a holder is deleted,
call `forget_token_holder()` from `laravel-rust-api-tokens` in the same transaction: the grants the holder gave end
(`GrantRevoked` with the reason `HolderDeleted`), the clients acting for it are removed (`ClientDeleted`), and its
codes not yet exchanged are deleted.

## Translations

The wording of the pages is in `vendor/oauth/i18n.ts`, English and German; override any of it under the same key in your shared translations. The errors of registering and consenting are English sentences. `MESSAGES` lists every one of them by a name with the prefix `oauth_`, such as `oauth_too_many_grants`: hand them to your translations and translate them under `validation.<name>`, by these names, not by their text, so a reworded message keeps its translation:

```rust
.with_localization_config(|localization| {
    for (name, english) in laravel_rust_oauth::MESSAGES {
        localization.add_validation_template(*name, *english);
    }
})
```

The German ones are in [README.de.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/README.de.md#übersetzungen). The errors of the token endpoint are OAuth's codes, for programs.

## Updating

After `cargo update`, run `laravel oauth:ui` with `ui`, so the pages in `resources/js` match the new version; `assert_ui_current` fails until you do, and `laravel migrate`, as a new version may bring a migration. A new minor version can change what your code uses: the [CHANGELOG](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/CHANGELOG.md) says under **Upgrading** what to do.

## Limitations

- **One resource.** Tokens are for one resource, such as the MCP endpoint.
- **No open registration.** Dynamic client registration (RFC 7591) isn't offered: MCP prefers metadata documents, and anyone could register a client otherwise.
- **`private_key_jwt` only for metadata documents.** Clients you register authenticate with `client_secret_basic` or `client_secret_post`. A document's keys come from its `jwks_uri`; keys written into the document (`jwks`) aren't read, so such a document needs `none` as well. Replays are caught through the cache: give the application a cache every server shares, such as the database or Redis. Where an agent's keys are and whether it must sign is read from its document when a person connects it; an agent that changes its document keeps what it said before for its tokens until it is connected again.
- **Opaque tokens.** No JWT: the resource asks the database, which ends a token the moment it is revoked.
- **Step-up is the resource's.** This server gives what the person allows and nothing more. A resource that wants more answers `insufficient_scope` with the scope it needs, as laravel-rust-mcp-access does for a tool that writes; the agent asks the person again, here.
- **The agents' limit holds per database.** A code is exchanged under an advisory lock for the person on PostgreSQL and a lock on the person's grants and the gap after them on MySQL and MariaDB, with their default isolation levels; SQLite writes one transaction at a time. An exchange the database ends for a conflict with another at the same time (a deadlock, a serialization failure, a lock waited for in vain, a row changed since it was read, or a busy SQLite database) starts again, up to three times, and then answers `503` `temporarily_unavailable` with `Retry-After`.
- **Requests wait in the session.** At most ten wait at once, each half an hour. As the session is written back whole after every request, two tabs opening the consent page in the same moment may lose one of their requests; the person starts the sign-in again. A page sent twice at the same moment gives one code, through the cache: with several servers, give the application a cache they share.
- **Addresses that hide another network.** Documents and keys are fetched only from global addresses, and an IPv4 address inside NAT64's well-known prefix or 6to4 decides for itself. A NAT64 prefix of the network operator's own looks like any global address: where the server reaches IPv4 through one, its own IPv4 network stays reachable that way.
- **The switch holds `true` or `false`.** The framework counts any other value stored for `oauth` in the `features` table as on, and replaces one that isn't JSON with the default, on. Change the switch only through the package or `laravel::feature`, never by hand in the table.

## Developing

```sh
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked             # against PostgreSQL at DATABASE_URL
cargo deny check
npm ci && npm run types:check && npm run check && npm test
```

## License

MIT. See `LICENSE`.
