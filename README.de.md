# Laravel Rust OAuth

Ein Autorisierungsserver nach OAuth 2.1 für Anwendungen mit
[Laravel for Rust](https://github.com/laravel/rust-framework), wie das
[Model Context Protocol](https://modelcontextprotocol.io/specification/draft/basic/authorization) ihn verlangt: Ein
Agent verbindet sich mit deinem MCP-Server, die Person meldet sich an und stimmt im Browser zu, und niemand kopiert ein
Token. Mehr will er nicht sein: Seine Tokens gelten für eine Ressource, etwa den MCP-Endpunkt, und Agenten nennen sich
über ein Metadaten-Dokument oder werden von dir registriert, denn eine dynamische Client-Registrierung gibt es nicht.

Das ist ein Community-Paket. Laravel stellt es nicht her, pflegt es nicht und befürwortet es nicht.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-oauth.svg)](https://crates.io/crates/laravel-rust-oauth)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-oauth)](https://docs.rs/laravel-rust-oauth)
[![CI](https://github.com/bastianhenneberg/laravel-rust-oauth/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-oauth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-oauth.svg)](LICENSE)

[English](README.md)

- **Autorisierungscode mit PKCE**, nur S256, Weiterleitungsadressen exakt verglichen (auf Loopback jeder Port, wie RFC
  8252 es verlangt) und der Aussteller in jeder Antwort (RFC 9207).
- **Agenten nennen sich selbst** über ein Metadaten-Dokument, das sie veröffentlichen (Client ID Metadata Document, wie
  MCP es bevorzugt), oder du trägst sie ein. Niemand legt einen Client an, nur weil er fragt.
- **Signierte Client-Nachweise** (`private_key_jwt`, RFC 7523) für Agenten, die ihre Schlüssel veröffentlichen.
- **Codes und Refresh-Tokens gelten einmal.** Kommt einer zurück, endet alles, was er gegeben hat (RFC 6749, RFC 9700).
- **Nie mehr als die Person.** Die Zustimmungsseite bietet nur an, was die Person geben darf, und ein Refresh erweitert
  die Rechte nie.
- **Dienstkonten ohne Browser**, über `client_credentials`; ihre Clients gehen alle auf einmal, mit denselben wenigen
  Abfragen für einen wie für viele.
- **Die Tokens sind API-Tokens** von `laravel-rust-api-tokens`, an eine Ressource gebunden und eine Stunde gültig.
- **Vorsichtiges Abrufen**: Dokumente und Schlüssel nur über HTTPS und von öffentlichen Adressen.
- **Seiten** zum Zustimmen und für die verbundenen Agenten, für Inertia und React mit dem Feature `ui`; ohne das Feature
  antworten dieselben Routen mit JSON.

## Schnellstart

Laravel for Rust 0.5 · Rust 1.99. Du brauchst einen Datenbanktreiber und die Tabelle `features` des Frameworks
(`laravel::feature::table!()`), die eine neue Anwendung nicht hat, `laravel-rust-api-tokens` 0.10,
`laravel-rust-mcp-access` 0.15 für den Endpunkt, mit dem sich Agenten verbinden, und `APP_URL` auf die Adresse, unter
der Agenten sie erreichen; für die Seiten (`ui`) Inertia mit React, `laravel-rust-wayfinder` 0.5 mit seinem Provider,
die shadcn/ui-Komponenten, die `laravel oauth:ui` nennt, und eine eigene `DataTable`-Komponente, die die Seiten über
`<OAuthUi DataTable={…}>` bekommen.

```sh
cargo add laravel-rust-oauth --features ui
cargo add laravel-rust-mcp-access laravel-rust-api-tokens schemars
```

Mit [`laravel-rust-mcp-access`](https://crates.io/crates/laravel-rust-mcp-access) ist die Ressource sein Endpunkt, und
die Rechte sind seine Bereiche. Trag die Provider von `laravel-rust-api-tokens` und `laravel-rust-mcp-access` ein, wie
ihre Schnellstarts zeigen, und häng an den zweiten `.authorized_here()`, damit sein Endpunkt Agenten diesen Server
nennt. Der Provider dieses Pakets kommt nach ihnen:

```rust
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>()),
);

routing.web(|route| route.group(laravel_rust_oauth::routes));
// Die Endpunkte für Agenten müssen an der Wurzel liegen (RFC 8414), daher hat die Gruppe api kein eigenes Präfix,
// und jede andere API-Route nennt `/api` selbst, wie unten.
routing
    .api(|route| {
        route.group(laravel_rust_oauth::client_routes);
        route.prefix("/api").group(routes::api::routes);
    })
    .api_prefix("");
```

```sh
laravel oauth:ui             # schreibt die Seiten nach resources/js
laravel wayfinder:generate   # schreibt die Prop-Typen der Seiten
laravel migrate
```

Die [Anleitung auf docs.rs](https://docs.rs/laravel-rust-oauth) richtet alles Schritt für Schritt ein (auf Englisch):
die Einstellungen, mehrere Hosts, eingetragene Agenten und Dienstkonten, die Seiten, ein neues Passwort und die
deutschen Übersetzungen.

## Umfang

Das ist der Autorisierungsserver, den MCP verlangt, kein allgemeiner: Es gibt keinen Passwort-Grant, keinen Implicit
Grant und keine dynamische Client-Registrierung (RFC 7591), und die Tokens sind undurchsichtig und für eine Ressource.

## Stand

Früh und in Bewegung mit Laravel for Rust (0.x). Eine Minor-Version kann bestehenden Code brechen; jeder Bruch steht im
[CHANGELOG](CHANGELOG.md), mit den Schritten zum Umstieg. Sicherheitskorrekturen gibt es für die neueste Minor-Version:
Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](SECURITY.md) beschrieben.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
