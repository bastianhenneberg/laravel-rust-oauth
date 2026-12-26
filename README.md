# Laravel Rust OAuth

An OAuth 2.1 authorization server for [Laravel for Rust](https://github.com/laravel/rust-framework) applications, as
the [Model Context Protocol](https://modelcontextprotocol.io/specification/draft/basic/authorization) asks for: an
agent connects to your MCP server, the person signs in and agrees in the browser, and nobody copies a token. It is
built for that and no more: its tokens are for one resource, such as the MCP endpoint, and agents name themselves by a
metadata document or are registered by you, as there is no dynamic client registration.

This is a community package. It is not made, maintained or endorsed by Laravel.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-oauth.svg)](https://crates.io/crates/laravel-rust-oauth)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-oauth)](https://docs.rs/laravel-rust-oauth)
[![CI](https://github.com/bastianhenneberg/laravel-rust-oauth/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-oauth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-oauth.svg)](LICENSE)

[Deutsch](README.de.md)

- **Authorization code with PKCE**, S256 only, redirect addresses compared exactly (on loopback any port, as RFC 8252
  asks), and the issuer in every answer (RFC 9207).
- **Agents name themselves** by a metadata document they publish (Client ID Metadata Document, as MCP prefers), or you
  register them. Nobody registers a client by asking.
- **Signed client assertions** (`private_key_jwt`, RFC 7523) for agents that publish their keys.
- **Codes and refresh tokens work once.** One that comes back ends everything it gave (RFC 6749, RFC 9700).
- **Never more than the person.** The consent page offers only what the person may give, and a refresh never widens
  the scopes.
- **Service accounts without a browser**, through `client_credentials`; their clients go all at once, in the same few
  queries for one as for many.
- **The tokens are API tokens** of `laravel-rust-api-tokens`, bound to one resource and working for an hour.
- **Guarded fetching**: documents and keys only over HTTPS and from public addresses.
- **Pages** for consenting and for the connected agents, for Inertia and React with the `ui` feature; without it, the
  same routes answer JSON.

## Quick start

Laravel for Rust 0.5 · Rust 1.99. You need a database driver and the framework's `features` table
(`laravel::feature::table!()`), which a new application doesn't have, `laravel-rust-api-tokens` 0.10,
`laravel-rust-mcp-access` 0.15 for the endpoint agents connect to, and `APP_URL` set to the address agents reach; for
the pages (`ui`), Inertia with React, `laravel-rust-wayfinder` 0.5 with its provider, the shadcn/ui components
`laravel oauth:ui` names, and a `DataTable` component of your own, handed to the pages with `<OAuthUi DataTable={…}>`.

```sh
cargo add laravel-rust-oauth --features ui
cargo add laravel-rust-mcp-access laravel-rust-api-tokens schemars
```

With [`laravel-rust-mcp-access`](https://crates.io/crates/laravel-rust-mcp-access), the resource is its endpoint and the
scopes are its areas. Register the providers of `laravel-rust-api-tokens` and `laravel-rust-mcp-access` as their quick
starts show, and add `.authorized_here()` to the latter's, so that its endpoint names this server to agents. This
package's provider comes after them:

```rust
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>()),
);

routing.web(|route| route.group(laravel_rust_oauth::routes));
// The endpoints for agents must sit at the root (RFC 8414), so the api group gets no prefix of its own,
// and every other API route names `/api` itself, as below.
routing
    .api(|route| {
        route.group(laravel_rust_oauth::client_routes);
        route.prefix("/api").group(routes::api::routes);
    })
    .api_prefix("");
```

```sh
laravel oauth:ui             # writes the pages into resources/js
laravel wayfinder:generate   # writes the pages' prop types
laravel migrate
```

The [guide on docs.rs](https://docs.rs/laravel-rust-oauth) sets everything up step by step: the settings, several hosts,
registered agents and service accounts, the pages, a new password and the German translations.

## Scope

This is the authorization server MCP asks for, not a general one: there is no password grant, no implicit grant and no
dynamic client registration (RFC 7591), and the tokens are opaque and for one resource.

## Status

Early and moving with Laravel for Rust (0.x). A minor version can break your code; every break is listed in the
[CHANGELOG](CHANGELOG.md) with the steps to upgrade. Security fixes go to the latest minor version: report a
vulnerability privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
