# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## 0.14.2 – 2027-01-02

An agent's long name stays inside the consent page and the list of connected agents.

### Upgrading

With `ui`, run `laravel oauth:ui`, as after every update. No table changes.

### Fixed

- A name without a space, which the agent chooses itself, breaks. It made the consent page wider than a phone, the list
  of agents scroll sideways, and ran out of the question before disconnecting. Long titles break, too.
- The changelog dates 0.14.1 to the day it was released.

## 0.14.1 – 2026-12-30

Nothing given at the moment a person's password changes, or a holder is switched off, outlives the change.

### Upgrading

Raise `laravel-rust-api-tokens` to 0.11.1 and implement `hold_token_holder` on the user and on the service account, with
the row locked, as its CHANGELOG shows: every way of issuing holds the holder with it first. Without it nothing is
locked, and a change committed while a token is issued is still missed. Its CHANGELOG also says when to read the clock
for `tokens_valid_since`: a code given meanwhile outlives a moment read too early, even where tokens are revoked.

### Security

- A consent, a code exchanged, a refresh or a client's own token request read its holder, and the token or code came a
  moment later. A new password committed in between didn't stop it: the code or token came after the change, and the
  grant lived on. On PostgreSQL a refresh at that moment kept its new access token until it expired; on MySQL and
  MariaDB an exchanged code kept its grant. Each of them now holds the holder first in its transaction, before the
  code, the grant or the client: a new password or a switch off that comes at that moment waits and then ends what
  was given, or comes first and the request finds it. A consent whose person's credentials changed since the page was
  answered gives no code and says the request expired.

## 0.14.0 – 2026-12-29

Deleting a person no longer waits for the codes of everyone else on MySQL and MariaDB.

### Upgrading

Raise this dependency to `0.14` and run `laravel migrate`: a migration adds two indexes, on the holder of
`oauth_authorization_codes` and on `expires_at` of `oauth_refresh_tokens`. Both tables stay small, as `oauth:prune`
clears them. `laravel-rust-api-tokens` stays at 0.11 and `laravel-rust-mcp-access` at 0.16.

**Delete people with up to three attempts**, as the guide says: put the deletion and `forget_token_holder()` in
`db::transaction_with_attempts(3, …)`. With the new indexes, MySQL and MariaDB may end a deletion for a deadlock (error
1213) more often than before when it meets another change, such as `oauth:prune`. A transaction with a single attempt
then fails, and the person stays.

### Fixed

- On MySQL and MariaDB, deleting a person locked the authorization codes of everyone, because the table had no index on
  the holder. The deletion waited for whoever exchanged a code at that moment, and MariaDB ended it with error 1020 when
  `oauth:prune` cleaned up at the same time. A deadlock stays possible, so the transaction around the deletion is still
  yours to repeat (see Upgrading).
- `oauth:prune` finds the refresh tokens past their end by an index instead of reading the whole table.
- `oauth:prune` tries deleting the codes and refresh tokens past their end up to three times when the database ends it
  for a conflict, as it did already for the grants. It gave up at the first.
- The guide says that `laravel feature:purge` without names switches the server on again.

### Changed

- Whether an error is a conflict between transactions is told by `is_transaction_conflict` of `laravel-rust-support`
  0.3.1. The same errors count as before.

## 0.13.0 – 2026-12-27

The package runs on `laravel-rust` 0.7, and changes of clients start again by themselves when they meet another
change.

### Upgrading

This release requires `laravel-rust` 0.7. Upgrade the application to it first, as its `docs/upgrade.md` describes for
0.6 and 0.7, and raise this dependency to `0.13` in the same step, with `laravel-rust-api-tokens` at 0.11 and
`laravel-rust-mcp-access` at 0.16 if you use it: an application on `laravel-rust` 0.7 can't use a package built for
0.5. With `ui`, run `laravel oauth:ui`, then `laravel wayfinder:generate`, as after every update.

- No table and no route parameter of this package has another name: the framework's new rules for plurals and
  singulars (its 0.6) don't touch them. Look at your own models and resource routes, as its `docs/upgrade.md` says.
- Code of yours that called `Client::remove` again after a deadlock can go. A transaction of yours around it is still
  yours to repeat.
- Listeners that act in the transaction of `ClientDeleted`, `ClientSecretRotated` and `GrantRevoked` may run once per
  attempt when clients change, too, as they did when a grant was revoked. What they write in the database is rolled
  back with the attempt.

### Fixed

- `Client::rotate_secret`, `remove` and `remove_acting_for_holder` are tried up to three times when the database ends
  them for a conflict, such as a deadlock with the deletion of a person who has an unused code for the client. They
  failed with a server error.
- `prune` and `oauth:prune` end an expired grant and its access token in one transaction, in the order every change of
  a grant locks them. A failure in between left the token without its grant.

### Changed

- The rule for `trust_hosts` is `TrustedHosts` of `laravel-rust-support` 0.3, which `laravel-rust-mcp-access` uses,
  too. Every issuer stays as it was.
- `PlainSecret` and `MenuItem` are those of `laravel-rust-support` 0.3.
- The guide says how to make a client for a holder that may be deleted at the same moment.

## 0.12.1 – 2026-12-26

### Fixed

- On a narrow screen, the page of connected agents says what each agent may do, under its name; the column that says it
  is hidden there. Run `laravel oauth:ui` to update the page.

## 0.12.0 – 2026-12-26

The scopes are the abilities of `laravel-rust-api-tokens` 0.10, whose label is a `Text`, which only `text!("…")`
makes: the pages get it in English and say it in the reader's language.

### Upgrading

Raise this dependency to `0.12` together with `laravel-rust-api-tokens` 0.10 (see its CHANGELOG), and
`laravel-rust-mcp-access` to 0.15 if you use it. With `ui`, run `laravel oauth:ui`, then `laravel wayfinder:generate`,
as after every update.

The scopes are the abilities you declare with `laravel-rust-api-tokens`, so their labels change there:

```rust,ignore
// Before
pub const NOTES: Ability = Ability::new("notes", "areas.notes");

// After
pub const NOTES: Ability = Ability::new("notes", text!("Notes"));
```

A label that was a key of a translation becomes its English text; share the translation under that text with your
pages. The consent page and the page of connected agents translate it as before.

### Changed

- The `label` of each of a `Connection`'s `scopes` is an `Option<Text>`, the scope's label in English, where it was a
  `&'static str`; the pages get the same string as before. In Rust, `label.english()` is that string.

## 0.11.0 – 2026-12-24

Removing a client no longer deadlocks with an agent that connects at the same moment, and the package's messages come
with their German translation.

### Upgrading

Raise this dependency to `0.11` together with `laravel-rust-api-tokens` 0.9 (see its CHANGELOG), and
`laravel-rust-mcp-access` to 0.13 if you use it. With `ui`, run `laravel oauth:ui`, then `laravel wayfinder:generate`,
as after every update.

An application that collects the menu entries of several of this author's packages in one list raises them in the same
step: `MenuItem` is one type only where they use the same `laravel-rust-support`, here 0.2.

1. `Grant::revoke` and `Client::remove` return `laravel::Result<bool>`: `false` when the grant or client was gone
   already. A function that ended in one of them and returned `laravel::Result<()>` ends in `grant.revoke(..).await?;
   Ok(())`.
2. `rotate_secret` answers `404` for a client removed meanwhile, where it gave a secret that opened nothing.
3. `MESSAGES` is gone. Delete the translations under `validation.oauth_…` and the call that added the list to your
   localization: German comes with the package. For another language or your own wording, add the English text to your
   `lang/<locale>.json`, which wins over the package's.
4. Removing a public client, or one with a metadata document, costs two more queries, three with an unused code.
   Deleting a holder costs three more, and on MySQL and MariaDB exchanging a code one more, up to four for a person who
   connected an agent before. An application that counts its queries in a test raises its numbers by as much.

### Added

- The German translation of every message, `lang/de.json`, looked up by the framework.

### Changed

- `MenuItem` and `PlainSecret` are from `laravel-rust-support` 0.2, as in this author's other packages from now on.
- `Grant::revoke` and `Client::remove` say whether they did it. Removing a client that is gone tells nobody of it a
  second time.
- Requests without a client are counted by the framework's `request.ip_network()`, the same networks as before.
- `Grant::revoke` and `disconnect` try up to three times when the database ends them for a conflict, such as a deadlock;
  inside a transaction of yours once. A listener of `GrantRevoked` or `TokensRevoked` with `at_dispatch` then runs once
  more, and what it wrote in the attempt before is undone. What it does outside the database isn't: do that in a
  listener without `at_dispatch`.

### Fixed

- `Client::remove`, `rotate_secret` and `remove_acting_for_holder` could deadlock with the exchange of a code of the
  same client, and answer `500`. An exchange locks its code first and the client's row last; removing the client locked
  the row first and took the codes along. They lock the client's unused codes before everything else now, and start
  again when a code came meanwhile. The unused codes of a deleted holder go before their grants for the same reason.
- Disconnecting an agent could deadlock with its used code sent again, and answer `500` on PostgreSQL. The grant of a
  used code ends without the code's lock now.
- On MySQL and MariaDB, disconnecting an agent or revoking its token could deadlock with the exchange of a new code of
  the same person, and answer `500`. The exchange locks the person's grants in the order of every other change now. One
  case is left where the database still ends one of the two: the grant's token was cleaned up and was the newest of all.
  Both start again then.
- On MySQL, deleting a holder could leave a grant behind that was given after the application's transaction began. It
  opened nothing, as its tokens were gone.
- The pages find an application's own wording, and the labels of its scopes that are keys of a translation, with
  `laravel-rust-localization` 0.9 too, which shares every text by its whole key instead of by groups. Earlier versions
  work as before.

### Removed

- `MESSAGES`, the names to translate the messages under.

### Documentation

- The guide says that the transaction in which an application deletes a holder is the application's to try again.

## 0.10.0 – 2026-12-23

The package runs on `laravel-rust` 0.5, with `laravel-rust-api-tokens` 0.8 and, for its pages,
`laravel-rust-wayfinder` 0.5.

### Upgrading

This release requires laravel-rust 0.5. Upgrade the application to laravel-rust 0.5 first, as its `docs/upgrade.md`
describes, and raise this dependency to `0.10` in the same step, with `laravel-rust-api-tokens` 0.8: an application on
laravel-rust 0.5 can't use a package built for 0.4. With `ui`, raise `laravel-rust-wayfinder` to 0.5 as well and run
`laravel oauth:ui`. Nothing else changes in the application.

### Changed

- `oauth:prune` deletes in the command itself again instead of in a task it started for that. laravel-rust 0.5 keeps
  large futures off the stack in debug builds, so a scheduled run no longer overflows it.

## 0.9.1 – 2026-12-22

### Fixed

- A token request (`client_credentials`) or a refresh at the same moment as the revocation of the token before it, the
  deletion of its holder or the removal of its client could deadlock and answer `500`. Revoking a token locks it first
  and the grant after; issuing a token locked the grant first and the token after, and removing a client or giving it a
  new secret locked the client first. Every change of a grant now takes one order: its access token, its refresh
  tokens, the grant, then its client. A token request or refresh whose token changed hands while it waited starts again
  from what is stored now; a client whose holder was deleted meanwhile gets `invalid_client`, a refresh whose grant
  ended `invalid_grant`.
- On MySQL and MariaDB, a deletion that finds a token through its holder and a request that locked it by its key can
  still each hold half of the same row. A token request or refresh the database ends for such a conflict starts again,
  as an exchange does, up to three times in all, and then answers `503` `temporarily_unavailable` with `Retry-After`
  instead of a `500`. The deletion may be the one the database ends; it can be tried again.
- `Client::remove`, `remove_acting_for_holder` and `rotate_secret` lock the clients' grants and their tokens before the
  clients' rows, and read the grants again under them, so a grant started meanwhile ends too. When a token request
  replaced a grant's token or started a grant while they waited, they start again, up to three times in all: its new
  token would be locked after the grant, and a second request holding that token and waiting for the grant would
  deadlock with them. Removing a client costs six queries instead of five; `remove_acting_for_holder`, and so deleting a
  holder, seven instead of five, still the same for one client as for many; a new secret six instead of four. With one
  or many grants each costs three more, once, and ending a grant that holds an access token, in every way one ends, one
  more for locking that token. An application that counts its queries in a test, as around deleting an account, raises
  its numbers by as much.

## 0.9.0 – 2026-12-21

### Added

- `Client::remove_acting_for_holder` removes every client acting for a holder at once, such as before a service account
  goes: in one transaction, with the same queries for one client as for many, where `remove` on each client costs
  five queries per client. The grants given to them end and `ClientDeleted` is told for each client, as with `remove`.
  Each grant still ends on its own (`Grant::revoke`), so a grant costs its queries as before. The clients are deleted by
  key, not one model at a time: listeners of the framework's `Deleted<Client>` don't hear of them.

### Changed

- Deleting a holder (`forget_token_holder()`) removes the clients acting for it this way, so deleting a holder with
  many clients no longer costs queries per client. `ClientDeleted` is still told for each; an application that listened
  to `Deleted<Client>` for it listens to `ClientDeleted` instead.

### Fixed

- `Client::remove` locked a client's grants before the client's own row, the other way round from a token request and
  a new secret, which lock the client first. Removing a client at the same time as either could end in a deadlock that
  undid one of them, or let an access token issued in between outlive its client until it expired. `remove` now locks
  the client's row first, and `remove_acting_for_holder` locks the holder's clients before their grants.

## 0.8.3 – 2026-12-18

### Documentation

- The README is short: what the package does, a quick start, what it leaves out and its status, with a note at the top
  that this is a community package, not made by Laravel. The reference moved to the guide on docs.rs
  (`docs/guide.md`, the crate documentation), whose examples compile as doctests; the German messages are listed there.
- The crate metadata links the documentation and says it is a community package.
- The quick start first names what the package needs, with Laravel for Rust 0.4 and Rust 1.99, and its steps run in
  the order shown.

### Security

- Requires `laravel-rust-api-tokens` 0.7.2 or newer, with its fix that keeps a presented token's secret out of debug
  output. This package's own lock file doesn't change an application's: an application whose `Cargo.lock` holds an older
  version runs `cargo update -p laravel-rust-api-tokens`.

## 0.8.2 – 2026-12-17

### Fixed

- `trust_hosts` takes an IPv6 address with or without its brackets, as the mcp-access package does: `::1` was never
  trusted, since a request names it as `[::1]`. The issuer of such a host keeps the brackets. The framework's own
  `trust_hosts` compares a request's host with its brackets, so there only `[::1]` names that address.
- Two first requests for the same agent that names itself by its metadata document, at the same moment, no longer
  end one of them in a `500`: the request that stores the client second uses the one the other stored, through the
  framework's `first_or_create`.
- An exchange the database ends for a lock waited for in vain or a row changed since it was read (MySQL and MariaDB),
  or for a busy or locked SQLite database, answers `503` `temporarily_unavailable` with `Retry-After` once its three
  attempts are spent, as a deadlock already did, instead of a `500`. The package now counts the same conflicts as
  the framework's `transaction_with_attempts`, which retried them already.

### Security

- The parameters of a token request, and the code, verifier and refresh token taken from them, no longer derive
  `Debug`: a debug line or panic message can't print a client secret, a code or a token into a log.

## 0.8.1 – 2026-12-17

### Fixed

- In a debug build, the scheduler no longer overflows its stack when it runs `oauth:prune`, which the provider schedules
  every day: a test of the application that runs `schedule:run` at its time aborted. laravel-rust 0.4 runs a scheduled
  command in frames that take most of the 2 MiB of a thread's stack there. The command now prunes in a task of its own,
  which starts at the foot of the stack. A release build, with its smaller frames, wasn't affected.

## 0.8.0 – 2026-12-17

### Upgrading

- Requires laravel-rust 0.4, laravel-rust-api-tokens 0.7 and, with `ui`, laravel-rust-wayfinder 0.4. laravel-rust 0.4
  closes several request and WebSocket memory amplification paths. Raise all four together; your code changes only
  where laravel-rust's own upgrade guide says so.

### Changed

- The signature of a client's assertion (`private_key_jwt`) is checked with aws-lc-rs instead of ring. laravel-rust
  0.4 installs aws-lc-rs as its TLS crypto provider, so ring would have come into your application through this
  package alone; now there is one crypto stack. RS256, PS256, ES256 and EdDSA are accepted as before.

### Documentation

- The examples of `OAuthServiceProvider` and `Client::acting_for` compile as doctests instead of being `ignore`d. The
  one of `acting_for` awaited the `Result` instead of the client (`?.await?`) and didn't compile as it was.
- The README's examples compile as doctests instead of being `ignore`d: `docs/readme-examples.md` has each one with
  what it needs around it, and `tests/readme.rs` keeps both READMEs showing the same code. The crate ships the file,
  so its doctests compile from the published crate too.
- The example that hands `MESSAGES` to the translations passes each name and text as `&str` (`*name, *english`): as it
  was, with the `&&str` the loop gives, it didn't compile.

## 0.7.0 – 2026-12-15

### Upgrading

1. `OAuthServiceProvider::new` takes the resource as `fn(&str) -> String`, which gets the server's issuer for the
   request, `APP_URL` unless the request names a host you trust, without a trailing slash. laravel-rust-mcp-access
   0.10 has its `resource` in that shape; until then, or for a resource of your own, write
   `OAuthServiceProvider::new::<User>(|issuer| format!("{issuer}/mcp"))`.
2. Nothing else changes until you name hosts with `trust_hosts`: the issuer and the resource stay `APP_URL`'s under
   every host.

### Added

- `trust_hosts`: the server is an issuer of its own under each host the application names, as for the framework's
  `trust_hosts`, such as a tenant's. A request for a trusted host gets that host as its issuer, in the metadata, the
  `iss` of every answer and the `aud` a signed assertion must name, written one way (`APP_URL`'s scheme, lower case,
  no dot at the end, a port only when it isn't the scheme's own), and the resource under it; every other host keeps
  `APP_URL`'s. `*` is for an application that turns every other host away before the server, as
  laravel-rust-multi-tenant does.

### Changed

- The metadata are cached with `Vary: X-Forwarded-Host`: their issuer follows the host, which behind a trusted proxy
  is the forwarded one.
- A request waiting for the person's answer keeps the issuer it was made to. An approval or refusal sent under another
  host, as a session shared across tenants' hosts allows, is answered as one for an expired request, and the request
  keeps waiting under its own host.

### Tests

- The test of the first grants exchanged at once makes a database of its own per process, so runs at the same time on
  one server don't share it, and drops the ones earlier runs left that nobody is connected to. Its URL keeps
  parameters such as `?ssl-mode=…`.

## 0.6.1 – 2026-12-13

### Upgrading

1. With `ui`, run `laravel oauth:ui` after raising the version: the pages' translation changed, and
   `assert_ui_current` fails until the application's copy is the new one.

### Fixed

- The pages take English for a language they have no texts in, whatever the locale is called. A locale named like a
  property every JavaScript object has, such as `constructor`, broke the page.

### Documentation

- What a listener with `at_dispatch` does outside the database, such as a mail sent or a request to another service,
  isn't undone when an exchange the database ended for a deadlock starts again: the README and the events say so, and
  that such things belong in a listener without `at_dispatch`, which runs after the commit.

## 0.6.0 – 2026-12-13

### Upgrading

1. Update laravel-rust-api-tokens to 0.6, as its CHANGELOG says under **Upgrading**, and run `laravel oauth:ui` with
   `ui`.
2. Set `APP_URL` to the address agents reach the application at. The issuer, the `iss` of every answer and the `aud`
   of a signed assertion are `APP_URL` now, not the host a request names: an agent that signs its assertions for
   another name of the server gets `invalid_client` until it asks the metadata again.
3. `MenuItem` is the one of laravel-rust-support, under the same path. It has a third field, `flag`, the feature flag
   its page answers under; code that reads `label` and `href` keeps working.
4. `PlainSecret` is the one of laravel-rust-support, under the same path, with `expose()` as before; its debug output
   is `PlainSecret([removed])`.
5. Translate the package's errors by their names under `validation.<name>`, such as `validation.oauth_too_many_grants`,
   instead of by their English text (the guide on docs.rs, "Translations").
6. Requests waiting for an answer on the consent page during the update are forgotten, as the session now keeps their
   holder in the form `user:7`: the person starts the sign-in again.
7. Check `client_requests_per_minute`. Every request to the token and revocation endpoints counts now, answered or not,
   30 a minute per address unless the provider says otherwise: agents that run on their provider's servers, such as
   the connectors of a chat assistant, share few addresses and may need more.

### Added

- `OAuthServiceProvider::client_requests_per_minute(n)`: how many requests one address may send to the token and the
  revocation endpoints a minute, 30 unless set. Agents on a provider's servers, such as the connectors of a chat
  assistant, share a few addresses among all of an application's people.

### Changed

- Every request to the token and the revocation endpoints counts, 30 a minute per address (an IPv6 one by its /64),
  before anything is looked up. Until now only a failure counted, after the lookup, so guesses sent at the same moment
  were each looked up before any of them was counted. A client sending more than 30 requests a minute from one
  address gets `429` with `Retry-After`; `client_requests_per_minute` on the provider sets another limit.
- A consent page sent twice at the same moment gives one code: the other answer is the page's error that the request
  has expired. Until now both read the request from the session before either removed it, and each got a code.
- The agents a person may connect are counted under a lock for the person when a code is exchanged: an advisory lock
  on PostgreSQL, a lock on the person's grants and the gap after them on MySQL and MariaDB. Codes exchanged at the
  same moment could each pass the count before, and a person end up over the limit. When MySQL or MariaDB end an
  exchange for a deadlock, as with a person's first two agents connected at once, it starts again, up to three times;
  after that the client gets `503` `temporarily_unavailable` with `Retry-After` instead of a server error. RFC 6749
  names that code only for the authorization endpoint; a client that doesn't know it still reads the `503` and
  `Retry-After` of HTTP.
- A misshapen setting of the provider, such as an access token's lifetime of 0 minutes, shows a client no more than a
  server error; the text, which names the setting, goes to the log. Until now it was the answer's message.
- Secrets, `client_id`s and consent requests are drawn with `random_token` of laravel-rust-support, which fails with an
  error where the operating system has no randomness, instead of stopping the server.
- `MESSAGES` comes from laravel-rust-support's `messages!`: the same names and texts, and a build fails on two
  messages with the same text.
- The holder a client acts for is read with `Holder`'s own form, `kind:key`, by `oauth:client --acting-for` and shown
  in it by `oauth:clients`, as before.
- The pages take the language of a locale written the way of Laravel (`de_DE`) as of BCP 47 (`de-DE`), and replace
  each placeholder by its whole name, so `:count` no longer changes the start of `:counter`, and only those given.
- `subtle` is no longer a dependency: PKCE compares with laravel-rust-support's `same_hash`. `base64` is 0.23, the
  version the framework uses.

### Security

- The issuer, `iss` (RFC 9207) and the `aud` a signed assertion must name (RFC 7523) are `APP_URL`. Until now they
  were built from the host a request named, so a request under another name of the server, such as a second domain
  pointing at it, made the server name that host as its issuer, and accept assertions made out to it.
- Metadata documents and key sets are no longer fetched from a network's own NAT64 prefix (`64:ff9b:1::/48`,
  RFC 8215) or the retired 6to4 relays (`192.88.99.0/24`, RFC 7526), which lead into a network, not to the internet.
- IPv6 addresses are fetched from only where they are global unicast (`2000::/3`), outside the IETF's protocol
  assignments (`2001::/23`, among them Teredo) and the documentation ranges (`2001:db8::/32`, `3fff::/20`, RFC 9637).
  Until now every IPv6 address not on a list of special ranges counted as public, such as `5f00::/16` (SRv6, RFC
  9602) or what IANA hasn't assigned yet.

### Documentation

- The README shows a setup without Inertia, how to hand `MESSAGES` to the translations, an agent's way from a token to
  the MCP endpoint with `client_credentials`, and what to do after `cargo update`.
- The README says that `APP_URL` has no path, as the metadata are at the root of its host, and that a NAT64 prefix of
  the network operator's own can't be told from a global address.
- The step-up limitation is the resource's: laravel-rust-mcp-access answers `insufficient_scope` for a tool that writes
  since 0.8, and the agent asks the person again here. The README said it wasn't answered yet.
- 0.4.4 was a patch release, yet refused a metadata document whose `token_endpoint_auth_methods_supported` lacks
  `none`, one that earlier versions took as a public client: such an agent couldn't connect again until 0.5.0 served
  one that signs with `private_key_jwt`.

### Semver

A minor release: laravel-rust-api-tokens 0.6, `MenuItem` with a third field, and the token and revocation endpoints
counting every request.

## 0.5.0 – 2026-12-12

### Added

- `private_key_jwt` (RFC 7523) for agents that describe themselves by a metadata document, as ChatGPT does. A document
  that offers it and names an HTTPS `jwks_uri` on a public address, with `token_endpoint_auth_signing_alg` RS256, PS256,
  ES256 or EdDSA or none named, signs its requests to the token and revocation endpoints with a JWT. Checked: the
  algorithm, never `none` or a shared-key one, no `crit` header, and a `typ`, if there is one, of a JWT or a client
  assertion, never another kind of token such as `at+jwt` (RFC 8725); `iss` and `sub` are the agent; `aud` is
  this server's issuer alone (RFC 10070); `exp` at most five minutes ahead, `nbf` and `iat` not in the future, with a
  minute's leeway; a `jti` works once, remembered in the cache until the assertion expires. The signature is checked
  with ring, by the key the assertion names with `kid`, or without one by the set's only key for its algorithm, so
  that an assertion costs a single check; a key that is for encryption (`use`) or names another `alg` signs nothing.
- An agent's key set is fetched as its document is: over HTTPS from public addresses only, without redirects, at most
  64 KiB in 5 seconds, as `application/json` or `application/jwk-set+json`. It is kept as its `Cache-Control` says,
  between five minutes and a day, an hour without one; a key the set doesn't hold fetches it once more. Every fetch
  counts, the first and one that fails as well, so the key set at one `jwks_uri` is fetched at most once a minute,
  whatever it answers.
- The metadata names `private_key_jwt` among the methods of both endpoints, and the algorithms it checks in
  `token_endpoint_auth_signing_alg_values_supported` and `revocation_endpoint_auth_signing_alg_values_supported`.

### Changed

- A document that offers only `private_key_jwt`, with keys this server fetches, is no longer refused: the agent must
  sign every request. One that offers `none` as well may leave the assertion out; one it sends must hold. A document
  that offers `private_key_jwt` without such keys still needs `none`.

### Fixed

- The error for a redirect URI that isn't allowed names every loopback host an HTTP address may use, `127.0.0.1` and
  `[::1]` as well as `localhost` (RFC 8252 §7.3), as the check has always accepted them; it named `localhost` alone.

### Upgrading

- Run `laravel migrate`: `oauth_clients` gets the columns `jwks_uri` and `requires_assertion`.
- Replays are caught through the cache. With several servers, give the application a cache they share, such as the
  database or Redis.

### Semver

A minor release: the package brings a migration the application has to run, and a document that offers only
`private_key_jwt` is served instead of refused. Every function of the package and its signature stay.

## 0.4.5 – 2026-12-12

### Fixed

- An access token ends at the moment its `expires_in` runs out, as a token's `exp` does (RFC 7519 §4.1.4), as codes,
  refresh tokens and grants do since 0.4.4. Until now it still worked in that very moment.

### Changed

- Requires laravel-rust-api-tokens 0.5.2.

## 0.4.4 – 2026-12-11

### Fixed

- A metadata document that prefers another client authentication but lists `none` among its
  `token_endpoint_auth_methods_supported` describes a public client, and is no longer refused. ChatGPT's document
  prefers `private_key_jwt` and offers `none`, so ChatGPT can now connect.
- A metadata document's `token_endpoint_auth_methods_supported` counts before its `token_endpoint_auth_method`, which
  counts only without the list (draft-ietf-oauth-client-id-metadata-document §5). A document whose list lacks `none`,
  such as one that offers only `private_key_jwt`, or an empty list, describes a confidential client and is refused;
  until now such a document was taken as a public client when it named no preferred method. A document that offers
  any `client_secret` method, or has a `client_secret`, is refused as well (§4.1).
- A public or document client that sends `client_assertion` to the token or revocation endpoint gets
  `invalid_client`, instead of being served as if it hadn't authenticated (§5).
- A code, a refresh token and a grant end at the moment their `expires_at` comes, as a token's `exp` does
  (RFC 7519 §4.1.4). Until now they still gave tokens in that very moment, while the grant was no longer listed or
  counted among the connected agents; a service account's grant whose time ran out was used once more instead of
  starting a new one.

## 0.4.3 – 2026-12-11

Nothing changes in how the package behaves.

### Documentation

- A test now proves what 0.4.1 already did: an expired grant is no longer listed among the connected agents, on
  their page or by `connections_of`, and doesn't count towards `max_grants_per_holder`.
- The README says in plainer words that a grant from before the credentials changed doesn't count towards
  `max_grants_per_holder`.

## 0.4.2 – 2026-12-11

### Fixed

- An agent connected before its holder's `tokens_valid_since`, such as before a new password, is no longer listed on
  the page of connected agents or by `connections_of`, and no longer counts towards `max_grants_per_holder`: its grant
  gives no token any more, but until its first refresh ended it, it was shown as connected and could keep the person
  from connecting a new agent.

## 0.4.1 – 2026-12-11

### Added

- A grant given before its holder's `tokens_valid_since` (laravel-rust-api-tokens 0.5.1), such as before a new
  password, gives no more tokens: its refresh token gets `invalid_grant` and ends the grant, with the new reason
  `RevokedBecause::CredentialsChanged`, and a code given before it is worth no token (RFC 9700 §4.14.2). It holds
  however the grant survived the change, without a listener having to catch it.

### Changed

- Requires laravel-rust-api-tokens 0.5.1.

## 0.4.0 – 2026-12-11

The pages' props are typed in Rust: each page is a struct with `#[derive(Page)]` of laravel-rust-wayfinder, whose
`wayfinder:generate` writes their TypeScript into the application, so a page reads exactly what its handler sends,
and an application's page map (`WayfinderServiceProvider::page_modules`) has them only in a build with the package.

### Upgrading

1. With `ui`: add `laravel-rust-wayfinder` 0.3.2 to the application and register its `WayfinderServiceProvider`, as
   the package's pages now read their props from `@/wayfinder/pages`.
2. Raise this dependency to `0.4`, run `laravel oauth:ui` for the pages and `laravel wayfinder:generate` for their
   types; `assert_ui_current` fails until the pages carry the new version.
3. Nothing else changes: the routes send the same JSON, and the Rust API is the same.

### Added

- `typescript`: `ts_rs::TS` for the types the routes answer with, prefixed `Oauth` (`OauthConnection`,
  `OauthScope`, `OauthClientKind`, …), for an application that writes its own pages against the JSON. `ui` brings it
  along.

### Changed

- The consent page, its error page and the page of connected agents are `#[derive(Page)]` structs; their `.tsx`
  read `PageProps<'vendor/oauth/…'>` instead of interfaces of their own.

## 0.3.1 – 2026-12-10

### Fixed

- The page of connected agents names itself in the application's header, as the other packages' pages do: it hands
  its title to the layout as a breadcrumb. Run `laravel oauth:ui` after the update.

## 0.3.0 – 2026-12-09

The package runs on laravel-rust 0.3, whose own database drivers replace sqlx.

### Upgrading

1. Upgrade the application to laravel-rust 0.3 first, as its `docs/upgrade.md` describes, and raise this dependency
   to `0.3` in the same step: the earlier releases of this package need laravel-rust 0.2.
2. Its migrations take the framework's renamed `Transaction` and run unchanged, under the names they had, so
   `laravel migrate` runs none of them again.
3. `REDIRECT_URI_INVALID` (`oauth_redirect_uri_invalid`) has new English: translate it again, as the guide's table
   does in German.
4. With `ui`, run `laravel oauth:ui` after raising the version: the consent page has new texts, and
   `assert_ui_current` fails until its pages carry the new version.

### Added

- The consent page tells a person sent the link by someone else to deny, and says that the name and description of a
  client with a document come from its host, unchecked. In German and English; run `laravel oauth:ui` after the update.
- `GET /oauth/authorize` answers one client (an IPv6 one by its /64) 60 times an hour, and one person sends the
  consent form 10 times an hour, also where it comes back for a choice to fix; past that, `429` with `Retry-After`. A
  script probing clients and redirect URIs, or making the server fetch client documents, ran unlimited before, and a
  session someone else got hold of could connect agent after agent.

### Changed

- A grant's holder and the stored hash of a code, refresh token or client secret are the API tokens' `Holder` and
  `SecretHash`, so the packages built on tokens share one of each. Nothing changes in what is stored or how.
- Requires laravel-rust 0.3 and laravel-rust-api-tokens 0.5, the release of the tokens for it.
- A redirect URI may not hold a parameter the answer brings: `code`, `state`, `iss`, `error`, `error_description` or
  `error_uri` (RFC 6749 §4.1.2, RFC 9207). Registering one, by hand or in a client's document, fails with
  `REDIRECT_URI_INVALID`, which says so now. A client registered before keeps its addresses.
- The `resource` a client asks for is compared as a URL: the scheme and host in any case, the default port named or
  not, and a slash at the end of the path or none. `https://app.example.com/mcp/` no longer gets `invalid_target`
  where the resource is `https://app.example.com/mcp`. One with a control character or a space, a fragment, or a user
  name or password (`https://someone@app.example.com/mcp`) still does.
- Failed attempts at the token and revocation endpoints count an IPv6 client by its /64 instead of its single
  address: a provider hands each client a whole /64 (RFC 4291, RFC 6177), so a guesser could take a fresh address
  for every 30 attempts. IPv4 addresses count as before.
- The stored SHA-256 of codes, refresh tokens and client secrets, its constant-time comparison, and `laravel oauth:ui`
  with `assert_ui_current` come from `laravel-rust-support`, which all of this author's packages share; `hex` is no
  longer a direct dependency. Nothing changes in how secrets are stored: existing grants and clients keep working.
- The page command keeps its messages. Where it differs: a file it can't write, read or remove is an error line and
  exit code 1, as a missing component is, instead of failing the command; a file where it needs a folder is named as
  in the way, instead of failing with "Not a directory"; a page reached through a symbolic link counts as outdated
  in `assert_ui_current`, as the command won't write through it.

### Documentation

- A new password disconnects the agents once the application revokes the person's tokens on it: a section says how.

### Semver

A minor release: the framework's types are part of the public API, and they are those of laravel-rust 0.3. Every
function of the package and its signature stay.

## 0.2.2 – 2026-12-09

### Changed

- `oauth:prune` says what it deletes: codes, refresh tokens and grants that can't be used any more, and clients
  described by a document that nobody connected for a day, or for the time set with `keep_unused_clients_for`.

### Documentation

- The README says under Limitations that the switch holds `true` or `false`: the framework counts any other
  value stored for `oauth` in the `features` table as on. Change it only through the package or `laravel::feature`.

## 0.2.1 – 2026-12-09

### Fixed

- A `client_id` with a control character, such as a NUL, in the form or the `Authorization` header of
  `/oauth/token` and `/oauth/revoke`, or in the query of `/oauth/authorize`, is answered as an unknown client:
  `invalid_client` at the token and revocation endpoints, the error page at the authorization endpoint. Before, it
  reached the database, which refuses a NUL, and the request ended in an internal error, without signing in. A
  `client_id` is printable ASCII (RFC 6749 Appendix A.1).

## 0.2.0 – 2026-12-08

The pages people use in the browser bring `Authenticate` with them, and the package moves to laravel-rust-api-tokens
0.4, whose holders always answer what their tokens may do.

### Upgrading

1. Raise the dependency to `0.2` together with laravel-rust-api-tokens `0.4`, whose `HasApiTokens` needs
   `may_use_tokens` and `may_grant` from every holder (see its CHANGELOG).
2. Take `Authenticate` out from in front of `routes`:

   ```rust,ignore
   // before
   routing.web(|route| route.middleware(Authenticate).group(laravel_rust_oauth::routes));
   // now
   routing.web(|route| route.group(laravel_rust_oauth::routes));
   ```

3. Call `menu().await?` where you called `menu()`.
4. Take your scheduled task for `oauth:prune` or `prune()` out: the package schedules it.

### Added

- The provider schedules `oauth:prune` daily on one runner, at 03:29 UTC unless `prune_daily_at` says otherwise.
- `keep_unused_clients_for`: how long a client that described itself by a document stays without a grant, as a
  `laravel::time` duration such as `2.days()`, 24 hours unless set; like `keep_log_for` of mcp-access.

### Changed

- `routes` mounts the framework's `Authenticate` in front of the consent page and the page of connected agents: a
  guest is sent to the login page and comes back to the request. Mounted without it, a guest's consent was refused
  back to the agent with `access_denied`.
- Switched off, the page of connected agents answers `404` too, where it stayed to disconnect, and `menu()` lists
  nothing. Clients and grants stay, and are there again once the server is on.
- `menu()` is async and returns a `Result`, as it reads the switch.
- Requires laravel-rust-api-tokens 0.4.

### Semver

A minor release: `menu()` is async, the page of connected agents answers `404` while the server is off, and
laravel-rust-api-tokens, whose `HasApiTokens` this package's public API uses, moves to 0.4.

## 0.1.2 – 2026-12-07

### Fixed

- A deleted holder left its clients, grants and authorization codes behind, a client acting for a deleted service
  account with its secret's hash among them. Forgetting the holder with `forget_token_holder()` of
  `laravel-rust-api-tokens` 0.3.1, which this release requires, now removes them in the same transaction.

### Added

- `RevokedBecause::HolderDeleted`, the reason a grant ends when whoever gave it is deleted.

## 0.1.1 – 2026-12-07

### Fixed

- The consent page fetches a client's metadata document, and stores the client, only for someone signed in who may
  consent; anyone else gets `refused` without a request going out.
- `oauth:prune` deletes clients that described themselves by a document, last fetched more than a day ago and with no
  grant. They are fetched again on their next request.

## 0.1.0 – 2026-12-07

The first version: an OAuth 2.1 authorization server, as the Model Context Protocol asks for, so that agents sign in
to an application's MCP server in the browser instead of with a copied token.

### Added

- `OAuthServiceProvider` with the resource its tokens are for, the scopes an agent may ask for, service accounts, and
  the lifetimes of access tokens (60 minutes), refresh tokens (30 days unused) and grants (90 days), and the number of
  agents a person may connect (20).
- The authorization code grant with PKCE (S256 only), exact redirect URIs with any port on a loopback address, the
  issuer in every answer (RFC 9207) and resource indicators (RFC 8707).
- Refresh tokens that rotate with every use; a reused refresh token or code ends its grant.
- The client credentials grant for confidential clients acting for a holder of the application's own, authenticated
  with `client_secret_basic` or `client_secret_post`. A client whose holder may no longer use tokens, such as a
  deactivated service account, is answered `unauthorized_client`.
- Clients named by the URL of a metadata document they publish (Client ID Metadata Document), fetched over HTTPS from
  public addresses only, and public and confidential clients the application registers: `Client::public`,
  `Client::acting_for`, `acting_for_holder`, `is_acting_for`, `rotate_secret`, `remove`.
- Revocation (RFC 7009) and the server's metadata (RFC 8414).
- The page of connected agents, where people end what they allowed; revoking an agent's API token anywhere ends its
  grant too. `connections_of` and `disconnect` do the same for any holder, such as for a tool of an MCP server.
- Events: `ClientRegistered`, `ClientSecretRotated`, `ClientDeleted`, `AccessGranted`, `GrantRevoked`.
- Console commands: `oauth:client`, also for a confidential client with `--acting-for service_account:7`, `oauth:clients`, `oauth:rotate-secret`, `oauth:delete-client`, `oauth:prune`.
- The feature flag `oauth`, on unless switched off.
- With `ui`: the consent page, its error page and the page of connected agents, in English and German, written into an
  application with `laravel oauth:ui`, and `assert_ui_current`.
