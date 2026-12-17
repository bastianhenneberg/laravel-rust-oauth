# Laravel Rust OAuth

Ein Agent wie Claude Code verbindet sich mit dem MCP-Server deiner Anwendung, die Person meldet sich an und stimmt im Browser zu, und niemand kopiert ein Token.

Ein OAuth-2.1-Autorisierungsserver für Anwendungen mit [Laravel for Rust](https://laravel.com/rust/docs), wie ihn die [Autorisierung des Model Context Protocol](https://modelcontextprotocol.io/specification/draft/basic/authorization) verlangt, im Geist von [Laravel Passport](https://laravel.com/docs/passport).

Ein Community-Paket. Laravel stellt es nicht her, pflegt es nicht und empfiehlt es nicht. English: [README.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/README.md).

**Frühe Version.** Dieses Paket ist jung, seine API kann sich bis 1.0 noch ändern. Die Versionen folgen semver: Eine Änderung, die bestehenden Code bricht, kommt mit einer neuen Minor-Version (0.x) und einem Eintrag in CHANGELOG.md. Es ist bereits in einer echten Anwendung im Einsatz. Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/SECURITY.md) beschrieben.

```rust
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(),
);

routing.api(|route| route.group(laravel_rust_oauth::client_routes)).api_prefix("");
routing.web(|route| route.group(laravel_rust_oauth::routes));
```

- **Die Tokens sind API-Tokens.** Ein Zugriffstoken ist ein Token von [laravel-rust-api-tokens](https://github.com/bastianhenneberg/laravel-rust-api-tokens), gebunden an die eine Ressource, für die es erbeten wurde, und eine Stunde gültig: Was API-Tokens prüft, prüft auch dieses, mit denselben Fähigkeiten, Ratenlimits und demselben Widerruf. Agenten zählen nicht zu den persönlichen Tokens; sie haben eine eigene Grenze, 20, wenn du keine andere wählst.
- **Keine offene Registrierung.** Agenten nennen sich über die HTTPS-Adresse eines Beschreibungsdokuments, das sie selbst veröffentlichen ([Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), wie MCP es bevorzugt), oder du trägst sie ein. Niemand legt Clients auf Zuruf an. Ein solcher Agent meldet sich ohne Geheimnis an: Sein Dokument führt `none` unter seinen `token_endpoint_auth_methods_supported` oder nennt, ohne diese Liste, `none` oder keine `token_endpoint_auth_method`. Ein Dokument, das ein gemeinsames Geheimnis anbietet, wird abgelehnt.
- **PKCE, genaue Adressen, der Aussteller.** Nur S256; Weiterleitungsadressen werden genau verglichen, eine Loopback-Adresse auf jedem Port (RFC 8252); jede Antwort trägt `iss` (RFC 9207). Eine Anfrage, deren Agent oder Adresse nicht vertrauenswürdig ist, wird auf der Seite beantwortet und nirgendwohin geschickt.
- **Codes und Refresh-Tokens gelten einmal.** Ein Code lebt eine Minute. Ein Refresh-Token wird bei jeder Nutzung ersetzt, lebt 30 Tage unbenutzt, und eine Freigabe endet nach 90 Tagen. Kommt ein Code oder Refresh-Token wieder, endet alles, was er gab (RFC 9700).
- **Nie mehr als die Person.** Die Zustimmungsseite bietet nur an, was die Person geben darf, und jede Erneuerung fragt neu. Eine Anfrage wird einmal beantwortet, auch wenn ihre Seite im selben Augenblick zweimal abgeschickt wird, und die Agenten, die eine Person verbinden darf, werden beim Einlösen eines Codes unter einer Sperre für die Person gezählt.
- **Dienstkonten ohne Browser.** Ein vertraulicher Client, der für einen eigenen Inhaber handelt, bekommt Tokens mit seinem Geheimnis (`client_credentials`), solange `may_use_tokens` seines Inhabers Ja sagt; sonst lautet die Antwort `unauthorized_client`.
- **Sofort beendet.** Auf der Seite der verbundenen Agenten trennt die Person einen Agenten; wird sein Token irgendwo widerrufen, endet er ebenso. Das gilt auch für ein neues Passwort, sobald das `tokens_valid_since` der Person sagt, wann es kam (siehe [Ein neues Passwort](#ein-neues-passwort)).
- **Gezähltes Raten.** Ein Client (ein IPv6-Client nach seinem /64) öffnet die Zustimmungsseite 60-mal in der Stunde und schickt 30 Anfragen in der Minute an den Token- und den Widerrufs-Endpunkt (`client_requests_per_minute`), jede gezählt, bevor etwas nachgeschlagen wird, so dass gleichzeitig geschickte Rateversuche der Zählung nicht davonlaufen; eine Person schickt das Zustimmungsformular 10-mal in der Stunde ab, ob es eine Anfrage erlaubt oder mit einer Auswahl zum Verbessern zurückkommt. Darüber lautet die Antwort `429` mit `Retry-After`. Jede Grenze erlaubt ihre Zahl auf einmal und gibt danach einen Versuch zurück, wie ihre Zeit vergeht; 60 pro Stunde heißt also nach den ersten 60 einer jede Minute.
- **Ein Aussteller je Host, dem du vertraust.** Der Aussteller des Servers, das `iss` jeder Antwort und das `aud`, das eine signierte Zusicherung nennen muss, sind `APP_URL`, und unter einem Host, den du mit `trust_hosts` nennst, etwa dem eines Mandanten, dieser Host. Jeder andere Host, den eine Anfrage nennt, bekommt den von `APP_URL`; so bringt eine Anfrage unter einem anderen Namen des Servers ihn nicht dazu, für diesen Namen zu sprechen.
- **Signierte Assertions (`private_key_jwt`).** Ein Agent, dessen Dokument `private_key_jwt` anbietet und seine Schlüssel über eine HTTPS-`jwks_uri` nennt, weist sich mit einem JWT aus, das er signiert (RFC 7523), wie ChatGPT. Geprüft werden RS256, PS256, ES256 und EdDSA mit [aws-lc-rs](https://crates.io/crates/aws-lc-rs), dem Krypto-Provider des Frameworks, `none` und Algorithmen mit gemeinsamem Schlüssel nie. Das `aud` der Assertion ist allein der Issuer dieses Servers (RFC 10070), sie lebt höchstens fünf Minuten, `iss` und `sub` sind der Agent, und ihre `jti` gilt einmal. Ein `typ` im Header nennt, wenn es da ist, ein JWT oder eine Client-Assertion (`client-authentication+jwt`), nie eine andere Art Token wie ein Access-Token. Die Assertion nennt ihren Schlüssel per `kid`, außer der Satz hat nur einen Schlüssel für ihren Algorithmus. Ein Agent, der nur `private_key_jwt` anbietet, muss jede Anfrage an Token- und Widerrufs-Endpunkt signieren; einer, der auch `none` anbietet, darf die Assertion weglassen, aber eine gesendete muss stimmen.
- **Geschütztes Abrufen.** Ein Beschreibungsdokument wird per HTTPS nur von öffentlichen Adressen geholt, ohne Weiterleitung und Proxy, höchstens 5 KiB in 5 Sekunden, und eine Stunde behalten. Der Schlüsselsatz eines Agenten ebenso, höchstens 64 KiB, behalten, wie sein `Cache-Control` sagt, zwischen fünf Minuten und einem Tag; ein noch unbekannter Schlüssel holt den Satz noch einmal. Jeder Abruf zählt, der erste und ein fehlgeschlagener ebenso: der Schlüsselsatz unter einer `jwks_uri` wird höchstens einmal pro Minute geholt, was sie auch antwortet.

## Voraussetzungen

- Rust 1.99 oder neuer
- `laravel-rust` 0.4 mit einem Datenbanktreiber und der Tabelle `features` (`laravel::feature::table!()`), getestet mit PostgreSQL
- `laravel-rust-api-tokens` 0.7, dessen Provider du ebenfalls einträgst: Das Paket stellt dessen Tokens aus
- `APP_URL` gesetzt auf die Adresse, unter der Agenten die Anwendung erreichen, ohne Pfad: Aussteller und Ressource liegen darunter, die Metadaten unter `/.well-known/oauth-authorization-server` ihres Hosts, außer eine Anfrage nennt einen Host, dem du [vertraust](#mehrere-hosts)
- Mit `ui`: `laravel-rust-wayfinder` 0.4 in der Anwendung, sein Provider eingetragen, für die Typen der Seiten

| Feature | Standard | Was es tut |
| --- | --- | --- |
| `ui` | nein | Die Zustimmungsseite, ihre Fehlerseite und die Seite der verbundenen Agenten, mit Inertia, ihre Props in Rust typisiert für `wayfinder:generate`, und `laravel oauth:ui`. Ohne antworten dieselben Routen mit JSON. |
| `typescript` | nein | `ts_rs::TS` für die Typen, mit denen die Routen antworten, mit dem Präfix `Oauth`, für eine Anwendung, die ihre eigenen Seiten gegen das JSON schreibt. `ui` bringt es mit. |

## 1. Installieren

```sh
cargo add laravel-rust-oauth --features ui
laravel oauth:ui
```

Die Seiten bauen auf deinen [shadcn/ui](https://ui.shadcn.com)-Komponenten `alert`, `badge`, `button`, `checkbox`, `dialog` und `field` auf. Fehlt eine, schreibt der Befehl nichts und nennt die fehlenden.

Ohne Inertia lässt du `ui` und `laravel oauth:ui` weg: `cargo add laravel-rust-oauth`, mit `typescript`, wenn deine eigenen Seiten in TypeScript geschrieben sind. Dieselben Routen antworten dann mit JSON. `GET /oauth/authorize` mit der Query des Agenten beantwortet die Anfrage so, wie die Zustimmungsseite sie zeigen würde, mit ihrer `authorization`; deine Seite schickt `{"authorization": …, "scopes": [die behaltenen Namen]}` an `POST /oauth/authorize` und bekommt `{"redirect_to": …}`, wohin der Browser als Nächstes geht, oder `DELETE /oauth/authorize` mit derselben `authorization`, um abzulehnen.

## 2. Provider eintragen

Nach dem Provider der API-Tokens, mit der Ressource, für die die Tokens gelten, und den Scopes, die ein Agent erbitten darf. Mit [laravel-rust-mcp-access](https://github.com/bastianhenneberg/laravel-rust-mcp-access) ist die Ressource dessen Endpunkt, die Scopes sind dessen Bereiche und `mcp:write`:

```rust
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(), // nur mit vertraulichen Clients
);
```

| Methode | Standard |
| --- | --- |
| `access_token_minutes(m)` | 60, höchstens ein Tag |
| `refresh_token_idle_days(d)` | 30, höchstens so lang wie eine Freigabe |
| `grant_days(d)` | 90: dann stimmt die Person erneut zu |
| `max_grants_per_holder(n)` | 20 Agenten, die eine Person gleichzeitig verbinden darf |
| `client_requests_per_minute(n)` | 30 Anfragen, die eine Adresse an den Token- und den Widerrufs-Endpunkt schickt |
| `trust_hosts([...])` | keiner: Der Aussteller ist unter jedem Host `APP_URL` (siehe [Mehrere Hosts](#mehrere-hosts)) |

Agenten, die auf den Servern eines Anbieters laufen, etwa die Connectors von ChatGPT oder Claude, erreichen deine Anwendung für alle ihre Personen von wenigen Adressen aus, und ihre Erneuerungen zählen mit: Erhöhe `client_requests_per_minute`, wenn sie `429` bekommen.

### Mehrere Hosts

Eine Anwendung, die neben dem Host von `APP_URL` unter eigenen Hosts antwortet, etwa einem je Mandant, nennt sie wie beim `trust_hosts` des Frameworks: einen Namen, `*.` und einen Namen für dessen Subdomains, oder `*` für jeden Host. Ein Port entfällt, ein Name außerhalb von ASCII steht in Punycode (`xn--…`).

```rust
OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
    .trust_hosts(["*.tenants.example.com", "shop.example.org"])
```

Eine Anfrage für einen von ihnen spricht als eigener Server: Ihr Aussteller ist dieser Host mit dem Schema von `APP_URL`, kleingeschrieben, ohne Punkt am Ende und mit Port nur, wenn er nicht der des Schemas ist, so hat ein Host genau einen Aussteller; die Ressource ist die, die `new` aus diesem Aussteller macht, und die Metadaten nennen die Endpunkte darunter. Hinter einem Proxy, dem das Framework vertraut (`trust_proxies`), zählt der Host, den er weiterreicht, genauso geprüft. Jeder andere Host bekommt Aussteller und Ressource von `APP_URL`.

> [!WARNING]
> Nenne `*` nur, wenn vor dem Server schon etwas jeden anderen Host abgewiesen hat, wie [laravel-rust-multi-tenant](https://crates.io/crates/laravel-rust-multi-tenant) einen Host, den kein Mandant hat. Sonst lässt jeder, der einen anderen `Host` schickt, den Server sich als diesen Host beschreiben, ein Angriff über den `Host`-Header.

Wo die Tabellen des Servers liegen, entscheidet das Paket nicht: Mit einer Datenbank je Mandant gehören dessen Clients, Freigaben und Tokens dem Mandanten.

## 3. Migrieren

```sh
laravel migrate
```

Vier Tabellen: `oauth_clients`, `oauth_grants`, `oauth_authorization_codes` und `oauth_refresh_tokens`. Führe es nach einem Update des Pakets erneut aus: 0.5 ergänzt `oauth_clients` um zwei Spalten, wo die Schlüssel eines Agenten liegen und ob er signieren muss. Das Paket löscht, was nicht mehr nutzbar ist, jeden Tag um 03:29 UTC mit `oauth:prune`, das es selbst auf einem Runner einplant, und mit ihm Clients, die sich per Dokument beschrieben haben und 24 Stunden unbenutzt blieben; setze `.prune_daily_at("02:45")` und `.keep_unused_clients_for(2.days())` am Provider für andere Werte.

## 4. Routen einhängen

Die Seiten brauchen eine angemeldete Person und bringen `Authenticate` mit: Wer nicht angemeldet ist, meldet sich erst an und kommt zurück; die Endpunkte für Agenten brauchen weder Session noch CSRF-Token und liegen an der Wurzel:

```rust
routing.api(|route| route.group(laravel_rust_oauth::client_routes)).api_prefix("");
routing.web(|route| route.group(laravel_rust_oauth::routes));
```

| Route | Was sie ist |
| --- | --- |
| `GET /.well-known/oauth-authorization-server` | Die Beschreibung des Servers (RFC 8414) |
| `GET, POST, DELETE /oauth/authorize` | Die Zustimmungsseite, Erlauben und Ablehnen |
| `POST /oauth/token` | Tokens für einen Code, ein Refresh-Token oder Client-Zugangsdaten |
| `POST /oauth/revoke` | Ein Agent beendet seine Freigabe (RFC 7009) |
| `GET /oauth/connections`, `DELETE /oauth/connections/{grant}` | Die Seite der verbundenen Agenten |

Der MCP-Endpunkt nennt diesen Server in seiner Beschreibung (RFC 9728) und in `WWW-Authenticate`, so findet ein Agent ihn selbst: mit laravel-rust-mcp-access über `McpAccessServiceProvider::authorized_by(issuer)`.

## 5. Was nur deine Anwendung weiß

Wer welchen Scope geben darf, beantwortet `HasApiTokens::may_grant` deiner Inhaber, wie bei jedem API-Token. Welche Agenten sich verbinden dürfen, entscheidest du: Wer ein Beschreibungsdokument veröffentlicht, darf immer; andere trägst du ein:

```rust
let new = Client::public("Inspector", ["http://localhost/oauth/callback"]).await?;
let service = Client::acting_for(&account, "Nightly import")?.await?; // service.secret, einmal gezeigt
let theirs = Client::acting_for_holder(&account).await?; // vor dem Ändern `client.is_acting_for(&account)` prüfen
```

oder mit `laravel oauth:client`, `oauth:client "Nightly import" --acting-for service_account:7`, `oauth:clients`, `oauth:rotate-secret` und `oauth:delete-client`.

Mit laravel-rust-mcp-access sorgen zwei Dinge dafür, dass die Zustimmungsseite anbietet, was das Token-Formular anbietet:

- Beantworte `may_grant` mit `laravel_rust_mcp_access::may_grant`, das einen Bereich nur dem gibt, der ihn erreicht: mcp-access fragt beides, dieses Paket nur `may_grant`.
- Gib die Übersetzung von `mcp-access.tokens.write` an deine Seiten weiter, die Beschriftung des Scopes `mcp:write`.

## 6. Einschalten

Der Server antwortet, solange das Feature-Flag `oauth` an ist, und das ist es von Haus aus. Aus, ist er weg: Alle Routen für Agenten, die Zustimmungsseite und die Seite der verbundenen Agenten antworten mit 404, und `menu()` liefert nichts. Clients und Freigaben bleiben und sind wieder da, sobald er an ist. Schon ausgestellte Tokens sind API-Tokens und wirken bis zu ihrem Ablauf; widerrufe sie als API-Tokens, um sie früher zu beenden.

```rust
laravel::feature::deactivate(laravel_rust_oauth::authorization_server).await?;
```

`laravel_rust_oauth::menu().await?` nennt die Seite der verbundenen Agenten für dein Menü, mit Schlüssel der Beschriftung, Link und Schalter, und nichts, solange der Server aus ist.

## Vom Agenten zum MCP-Endpunkt

Mit laravel-rust-mcp-access holt sich der Client eines Dienstkontos mit seinem Geheimnis ein Token und ruft damit den Endpunkt auf; ein Agent wie Claude Code macht dasselbe von selbst über den Browser:

```sh
laravel oauth:client "Nightly import" --acting-for service_account:7   # zeigt die client_id und einmal das Geheimnis
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d resource=https://app.example.com/mcp \
    https://app.example.com/oauth/token                                # {"access_token": …, "expires_in": 3600, …}
curl -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Accept: application/json, text/event-stream' \
    -H 'Content-Type: application/json' -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}' \
    https://app.example.com/mcp
```

Das Token erreicht, was das Dienstkonto geben darf, oder die Scopes, die die Anfrage mit `scope` nennt.

## Die Seiten

`laravel oauth:ui` schreibt sie nach `resources/js/pages/vendor/oauth` und `resources/js/vendor/oauth`. Zeige sie innerhalb von `<OAuthUi DataTable={…} Logo={…}>` und rahme `vendor/oauth/authorize/Show` und `vendor/oauth/authorize/Error` wie deine Anmeldeseiten, ohne die Navigation der App. Ein Test hält sie aktuell:

```rust
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_oauth::assert_ui_current("resources/js");
}
```

Die Seiten lesen ihre Props aus `@/wayfinder/pages`, das `laravel wayfinder:generate` aus den Rust-Typen des Pakets schreibt; ihre Namen beginnen mit `Oauth`.

## Ereignisse

`ClientRegistered`, `ClientSecretRotated`, `ClientDeleted`, `AccessGranted` und `GrantRevoked` mit dem Grund, ausgelöst in der Transaktion, die die Änderung macht. Keines trägt ein Geheimnis, einen Code oder ein Token. Ein Einlösen, das die Datenbank wegen eines Deadlocks beendet, beginnt von vorn: Ein Listener, der in der Transaktion handelt, läuft dann noch einmal, und was er dort schrieb, wird mit dem Versuch davor zurückgenommen. Was er außerhalb der Datenbank tat, etwa eine gesendete Mail oder eine Anfrage an einen anderen Dienst, wird nicht zurückgenommen: Tu so etwas in einem Listener ohne `at_dispatch`, der nach dem Commit läuft.

## Ein neues Passwort

Das Paket erfährt nichts von Passwortwechseln; es fragt den Inhaber. Das `tokens_valid_since` eines Inhabers aus `laravel-rust-api-tokens`, etwa der Zeitpunkt seines letzten neuen Passworts, beendet jede Freigabe, die vorher erteilt wurde: Ihr Zugriffstoken wird bei der nächsten Anfrage abgelehnt, ihr Refresh-Token bekommt `invalid_grant` und beendet die Freigabe (`GrantRevoked` mit `CredentialsChanged`, RFC 9700 §4.14.2), und ein vorher ausgestellter Code ist kein Token mehr wert. Eine solche Freigabe steht nicht mehr unter den verbundenen Agenten, weder auf ihrer Seite noch in `connections_of`, und zählt nicht bei `max_grants_per_holder` mit. Eine neue Zustimmung danach funktioniert wie zuvor. Geprüft wird bei jedem Ausstellen und jeder Nutzung eines Tokens, es hält also, wie auch immer die Freigabe den Wechsel überstanden hat, etwa durch einen Bau deiner Anwendung ohne dieses Paket. Clients, die für sich selbst handeln, weisen sich bei jeder Anfrage mit ihrem Geheimnis aus; eine Freigabe von ihnen gilt daher als in diesem Moment erteilt.

Die Tokens der Person beim Passwortwechsel zu widerrufen, mit einem Listener auf `PasswordChanged` von `laravel-rust-authentication`, der `user.revoke_tokens()` aufruft, beendet ihre Freigaben weiterhin sofort und räumt sie weg; das README von [laravel-rust-api-tokens](https://github.com/bastianhenneberg/laravel-rust-api-tokens) zeigt beides.

## Einen Inhaber löschen

Clients, Freigaben und Autorisierungscodes merken sich Art und Schlüssel ihres Inhabers, wie Tokens. Wo ein Inhaber
gelöscht wird, rufe in derselben Transaktion `forget_token_holder()` aus `laravel-rust-api-tokens` auf: Die Freigaben,
die er gegeben hat, enden (`GrantRevoked` mit dem Grund `HolderDeleted`), die Clients, die für ihn handeln, werden
entfernt (`ClientDeleted`), und seine noch nicht eingelösten Codes werden gelöscht.

## Übersetzungen

Die Texte der Seiten stehen in `vendor/oauth/i18n.ts`, Englisch und Deutsch; überschreibe jeden unter demselben Schlüssel in deinen geteilten Übersetzungen. Die Fehler beim Eintragen und Zustimmen sind englische Sätze. `MESSAGES` listet jeden mit einem Namen mit dem Präfix `oauth_`, etwa `oauth_too_many_grants`: Gib sie deinen Übersetzungen und übersetze sie unter `validation.<name>`, nach diesen Namen, nicht nach ihrem Text, so behält eine umformulierte Meldung ihre Übersetzung:

```rust
.with_localization_config(|localization| {
    for (name, english) in laravel_rust_oauth::MESSAGES {
        localization.add_validation_template(*name, *english);
    }
})
```

Die deutschen:

| Name | Deutsch |
| --- | --- |
| `oauth_client_name_invalid` | Wähle einen Namen mit höchstens 100 sichtbaren Zeichen. |
| `oauth_redirect_uris_required` | Ein öffentlicher Client braucht mindestens eine Weiterleitungsadresse. |
| `oauth_redirect_uri_invalid` | Weiterleitungsadressen müssen HTTPS-Adressen sein oder HTTP-Adressen auf 127.0.0.1, [::1] oder localhost, ohne Fragment und ohne Parameter wie code oder state. |
| `oauth_scopes_required` | Wähle mindestens ein Recht. |
| `oauth_too_many_grants` | Du hast so viele Agenten verbunden wie erlaubt. Trenne zuerst einen. |

Die Fehler des Token-Endpunkts sind die Codes von OAuth, für Programme.

## Aktualisieren

Nach `cargo update` führst du mit `ui` `laravel oauth:ui` aus, damit die Seiten in `resources/js` zur neuen Version passen; `assert_ui_current` schlägt fehl, bis du es tust, und `laravel migrate`, denn eine neue Version kann eine Migration mitbringen. Eine neue Minor-Version kann ändern, was dein Code benutzt: Das [CHANGELOG](https://github.com/bastianhenneberg/laravel-rust-oauth/blob/main/CHANGELOG.md) sagt unter **Upgrading**, was zu tun ist.

## Grenzen

- **Eine Ressource.** Tokens gelten für eine Ressource, etwa den MCP-Endpunkt.
- **Keine offene Registrierung.** Dynamische Client-Registrierung (RFC 7591) gibt es nicht: MCP bevorzugt Beschreibungsdokumente, und sonst könnte jeder einen Client anlegen.
- **`private_key_jwt` nur für Beschreibungsdokumente.** Eingetragene Clients melden sich mit `client_secret_basic` oder `client_secret_post` an. Die Schlüssel eines Dokuments kommen aus seiner `jwks_uri`; Schlüssel im Dokument selbst (`jwks`) werden nicht gelesen, ein solches Dokument braucht also auch `none`. Wiederholungen fängt der Cache: Gib der Anwendung einen Cache, den alle Server teilen, etwa die Datenbank oder Redis. Wo die Schlüssel eines Agenten liegen und ob er signieren muss, wird aus seinem Dokument gelesen, wenn eine Person ihn verbindet; ändert ein Agent sein Dokument, gilt für seine Tokens das Alte, bis er neu verbunden wird.
- **Undurchsichtige Tokens.** Kein JWT: Die Ressource fragt die Datenbank, so endet ein Token im Moment des Widerrufs.
- **Step-up ist Sache der Ressource.** Dieser Server gibt, was die Person erlaubt, und nicht mehr. Eine Ressource, die mehr will, antwortet `insufficient_scope` mit dem Scope, den sie braucht, wie laravel-rust-mcp-access bei einem Werkzeug, das schreibt; der Agent fragt die Person erneut, hier.
- **Die Grenze der Agenten gilt je Datenbank.** Ein Code wird unter einer Advisory-Sperre für die Person eingelöst auf PostgreSQL und unter einer Sperre auf den Grants der Person und der Lücke danach auf MySQL und MariaDB, mit deren voreingestellten Isolationsstufen; SQLite schreibt eine Transaktion nach der anderen. Ein Einlösen, das die Datenbank wegen eines Konflikts mit einem gleichzeitigen beendet (ein Deadlock, ein Serialisierungsfehler, eine vergeblich erwartete Sperre, eine seit dem Lesen geänderte Zeile oder eine belegte SQLite-Datenbank), beginnt von vorn, bis zu dreimal, und antwortet dann `503` `temporarily_unavailable` mit `Retry-After`.
- **Anfragen warten in der Session.** Höchstens zehn warten zugleich, jede eine halbe Stunde. Weil die Session nach jeder Anfrage ganz zurückgeschrieben wird, können zwei Tabs, die die Zustimmungsseite im selben Augenblick öffnen, eine ihrer Anfragen verlieren; die Person startet die Anmeldung neu. Eine Seite, die im selben Augenblick zweimal abgeschickt wird, gibt über den Cache einen Code: Gib der Anwendung bei mehreren Servern einen Cache, den sie teilen.
- **Adressen, hinter denen ein anderes Netz liegt.** Dokumente und Schlüssel werden nur von globalen Adressen abgeholt, und eine IPv4-Adresse im bekannten Präfix von NAT64 oder in 6to4 entscheidet selbst. Ein eigenes NAT64-Präfix des Netzbetreibers sieht aus wie jede globale Adresse: Erreicht der Server IPv4 darüber, bleibt sein eigenes IPv4-Netz auf diesem Weg erreichbar.
- **Der Schalter hält `true` oder `false`.** Das Framework zählt jeden anderen Wert, der für `oauth` in der Tabelle `features` steht, als an und ersetzt einen, der kein JSON ist, durch den Standard, an. Ändere den Schalter nur über das Paket oder `laravel::feature`, nie von Hand in der Tabelle.

## Entwickeln

```sh
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked             # gegen PostgreSQL unter DATABASE_URL
cargo deny check
npm ci && npm run types:check && npm run check && npm test
```

## Lizenz

MIT. Siehe `LICENSE`.
