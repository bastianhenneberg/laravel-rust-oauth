# Laravel Rust OAuth

An agent such as Claude Code connects to your application's MCP server, the person signs in and agrees in the browser, and nobody copies a token.

An OAuth 2.1 authorization server for [Laravel for Rust](https://laravel.com/rust/docs) applications, as the [Model Context Protocol's authorization](https://modelcontextprotocol.io/specification/draft/basic/authorization) asks for it, in the spirit of [Laravel Passport](https://laravel.com/docs/passport).

This is a community package. It is not made, maintained or endorsed by Laravel. Deutsch: [README.de.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/README.de.md).

**Early release.** This package is young, and its API may still change before 1.0. Versions follow semver: a change that breaks your code comes with a new minor version (0.x) and a note in CHANGELOG.md. It is already in use in a real application. Report vulnerabilities privately as described in [SECURITY.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/SECURITY.md).

```rust,ignore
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
- **Signed assertions (`private_key_jwt`).** An agent whose document offers `private_key_jwt` and names its keys by an HTTPS `jwks_uri` proves itself with a JWT it signs (RFC 7523), as ChatGPT does. RS256, PS256, ES256 and EdDSA are checked with [ring](https://crates.io/crates/ring); `none` and shared-key algorithms never. The assertion's `aud` is this server's issuer alone (RFC 10070), it lives at most five minutes, its `iss` and `sub` are the agent, and its `jti` works once. A header's `typ`, if there is one, names a JWT or a client assertion (`client-authentication+jwt`), never another kind of token such as an access token. The assertion names its key by `kid`, unless the set holds a single key for its algorithm. An agent that offers only `private_key_jwt` must sign every request to the token and revocation endpoints; one that offers `none` as well may leave the assertion out, but one it sends must hold.
- **PKCE, exact addresses, the issuer.** S256 only; redirect URIs compared exactly, a loopback address on any port (RFC 8252); every answer carries `iss` (RFC 9207). A request whose agent or address can't be trusted is answered on the page and sent nowhere.
- **Codes and refresh tokens work once.** A code lives a minute. A refresh token is replaced with every use, lives 30 days unused, and a grant ends after 90 days. A code or refresh token that comes back ends everything it gave (RFC 9700).
- **Never more than the person.** The consent page offers only what the person may give, and every refresh asks again.
- **Service accounts without a browser.** A confidential client acting for a holder of your own gets tokens with its secret (`client_credentials`), as long as `may_use_tokens` of its holder says yes; otherwise the answer is `unauthorized_client`.
- **Ended at once.** People disconnect an agent on the page of connected agents; revoking its token anywhere ends it too. That includes a new password, once the person's `tokens_valid_since` says when it came (see [A new password](#a-new-password)).
- **Counted guessing.** One client (an IPv6 one by its /64) opens the consent page 60 times an hour and fails at the token and revocation endpoints 30 times a minute; one person sends the consent form 10 times an hour, whether it allows a request or comes back for a choice to fix. Past that the answer is `429` with `Retry-After`.
- **Guarded fetching.** A metadata document is fetched over HTTPS from public addresses only, without redirects or a proxy, at most 5 KiB in 5 seconds, and kept for an hour. An agent's key set the same way, at most 64 KiB, kept as its `Cache-Control` says between five minutes and a day; a key it doesn't know yet fetches the set once more. Every fetch counts, the first and one that fails as well: an agent's key set is fetched at most once a minute, whatever its `jwks_uri` answers.

## Requirements

- Rust 1.99 or newer
- `laravel-rust` 0.3 with a database driver and the `features` table (`laravel::feature::table!()`), PostgreSQL tested
- `laravel-rust-api-tokens` 0.5, whose provider you register too: the package issues its tokens
- With `ui`: `laravel-rust-wayfinder` 0.3.2 in the application, its provider registered, for the pages' types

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

## 2. Register the provider

After the provider of the API tokens, with the resource the tokens are for and the scopes an agent may ask for. With [laravel-rust-mcp-access](https://github.com/bastianhenneberg/laravel-rust-mcp-access), the resource is its endpoint and the scopes are its areas and `mcp:write`:

```rust,ignore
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

## 3. Migrate

```sh
laravel migrate
```

Four tables: `oauth_clients`, `oauth_grants`, `oauth_authorization_codes` and `oauth_refresh_tokens`. Run it again after updating the package: 0.5 adds two columns to `oauth_clients`, where an agent's keys are and whether it must sign. The package deletes what can't be used any more every day at 03:29 UTC with `oauth:prune`, which it schedules itself on one runner, and with it clients that described themselves by a document and stayed unused for 24 hours; set `.prune_daily_at("02:45")` and `.keep_unused_clients_for(2.days())` on the provider for others.

## 4. Mount the routes

The pages need a signed-in person and bring `Authenticate` with them, so whoever isn't signed in signs in first and comes back; the endpoints for agents need neither a session nor a CSRF token and live at the root:

```rust,ignore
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

```rust,ignore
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

```rust,ignore
laravel::feature::deactivate(laravel_rust_oauth::authorization_server).await?;
```

`laravel_rust_oauth::menu().await?` lists the page of connected agents for your menu, and nothing while the server is off.

## The pages

`laravel oauth:ui` writes them to `resources/js/pages/vendor/oauth` and `resources/js/vendor/oauth`. Render them inside `<OAuthUi DataTable={…} Logo={…}>`, and frame `vendor/oauth/authorize/Show` and `vendor/oauth/authorize/Error` as your sign-in pages, without the app's navigation. A test keeps them current:

```rust,ignore
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_oauth::assert_ui_current("resources/js");
}
```

The pages read their props from `@/wayfinder/pages`, which `laravel wayfinder:generate` writes from the package's Rust types; their names begin with `Oauth`.

## Events

`ClientRegistered`, `ClientSecretRotated`, `ClientDeleted`, `AccessGranted` and `GrantRevoked` with the reason, dispatched inside the transaction that makes the change. None carries a secret, a code or a token.

## A new password

The package doesn't hear of password changes; it asks the holder. A holder's `tokens_valid_since` from `laravel-rust-api-tokens`, such as the moment of its last new password, ends every grant given before it: its access token is refused on the next request, its refresh token gets `invalid_grant` and ends the grant (`GrantRevoked` with `CredentialsChanged`, RFC 9700 §4.14.2), and a code given before it is worth no token. Such a grant is no longer listed among the connected agents, on their page and by `connections_of`, and doesn't count towards `max_grants_per_holder`. A new consent afterwards works as before. The check is made whenever a token is issued or used, so it holds however the grant survived the change, such as through a build of your application without this package. Clients acting on their own prove themselves with their secret on every request, so a grant of theirs is checked as given at that moment.

Revoking the person's tokens when the password changes, with a listener for `PasswordChanged` of `laravel-rust-authentication` that calls `user.revoke_tokens()`, still ends their grants at once and tidies them away; the README of [laravel-rust-api-tokens](https://github.com/bastianhenneberg/laravel-rust-api-tokens) has both.

## Deleting a holder

Clients, grants and authorization codes keep their holder's kind and key, as tokens do. Where a holder is deleted,
call `forget_token_holder()` from `laravel-rust-api-tokens` in the same transaction: the grants the holder gave end
(`GrantRevoked` with the reason `HolderDeleted`), the clients acting for it are removed (`ClientDeleted`), and its
codes not yet exchanged are deleted.

## Translations

The wording of the pages is in `vendor/oauth/i18n.ts`, English and German; override any of it under the same key in your shared translations. The errors of registering and consenting are English sentences, listed in `MESSAGES` by a name with the prefix `oauth_`. The errors of the token endpoint are OAuth's codes, for programs.

## Limitations

- **One resource.** Tokens are for one resource, such as the MCP endpoint.
- **No open registration.** Dynamic client registration (RFC 7591) isn't offered: MCP prefers metadata documents, and anyone could register a client otherwise.
- **`private_key_jwt` only for metadata documents.** Clients you register authenticate with `client_secret_basic` or `client_secret_post`. A document's keys come from its `jwks_uri`; keys written into the document (`jwks`) aren't read, so such a document needs `none` as well. Replays are caught through the cache: give the application a cache every server shares, such as the database or Redis. Where an agent's keys are and whether it must sign is read from its document when a person connects it; an agent that changes its document keeps what it said before for its tokens until it is connected again.
- **Opaque tokens.** No JWT: the resource asks the database, which ends a token the moment it is revoked.
- **No step-up.** An agent that needs a scope it wasn't given asks the person again; `insufficient_scope` isn't answered yet.
- **The agents' limit holds per request, not under a lock.** Codes of one person exchanged in the very same moment can each pass the count, so a person may end up one or two agents over it.
- **Requests wait in the session.** At most ten wait at once, each half an hour. As the session is written back whole after every request, two tabs opening the consent page in the same moment may lose one of their requests; the person starts the sign-in again.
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
