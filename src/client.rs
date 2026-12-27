//! The clients that may ask for tokens.
//!
//! Three kinds, each with the credentials of its kind: a **public** client the application registers, with the
//! addresses it may be sent back to; a **document** client, whose `client_id` is the HTTPS URL of a metadata document
//! it publishes there itself (Client ID Metadata Document); and a **confidential** client acting for a holder of its
//! own, such as a service account, which proves itself with a secret and gets tokens without a browser
//! (`client_credentials`).

use std::pin::Pin;

use laravel::db::{self, Builder, Json};
use laravel::http::client::reqwest;
use laravel::lang;
use laravel::model::{create, model, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::invalid;
use laravel_rust_api_tokens::{HasApiTokens, stored_holder_id};
use laravel_rust_support::random_token;
use serde::{Deserialize, Serialize};

use crate::attempt::{Attempt, CONFLICT_ATTEMPTS};
use crate::events::{ClientDeleted, ClientRegistered, ClientSecretRotated, RevokedBecause};
use crate::grant::{AuthorizationCode, Grant};
use crate::holders::Holder;
use crate::messages::{CLIENT_NAME_INVALID, REDIRECT_URI_INVALID, REDIRECT_URIS_REQUIRED};
use crate::secret::{self, PlainSecret, SecretHash};

/// How a client secret begins, so secret scanners recognize one.
const SECRET_PREFIX: &str = "oauth_cs_";

/// How often a change of clients is tried when what it has to lock changed while it waited: a token request replaced a
/// grant's token or started a first grant, or a person's consent gave a new code. Those would be locked only after the
/// client's row, and a request that holds one while it waits for a row held here would deadlock with it. Up to then
/// the attempt took nothing but locks, so it starts again; the last one goes on with what it holds.
const LOCK_ATTEMPTS: u32 = 3;

/// The longest name a client may have.
pub(crate) const LONGEST_NAME: usize = 100;

/// What kind of client it is, which says how it proves itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthClientKind"))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ClientKind {
    /// Registered by the application, with the addresses it may be sent back to; proves itself with PKCE.
    Public,
    /// Described by a metadata document at the HTTPS URL that is its `client_id`; proves itself with PKCE, and with an
    /// assertion signed by a key it publishes when its document offers `private_key_jwt`.
    Document,
    /// Acting for a holder of its own, such as a service account; proves itself with a secret.
    Confidential,
}

/// A client that may ask for tokens.
#[model(table = "oauth_clients")]
pub struct Client {
    /// Its key.
    pub id: i64,
    /// What it calls itself towards the server: a random name for a registered client, the URL of its metadata
    /// document for a document client.
    pub client_id: String,
    /// The name people see on the consent page and among their connected agents.
    pub name: String,
    /// How it proves itself.
    pub kind: ClientKind,
    #[serde(skip)]
    pub(crate) secret_hash: Option<SecretHash>,
    /// Where it may be sent back to after a consent, compared exactly; a loopback address on any port.
    pub redirect_uris: Json<Vec<String>>,
    /// What kind of holder a confidential client acts for.
    pub holder_type: Option<String>,
    /// Whom a confidential client acts for, among holders of that kind.
    pub holder_id: Option<i64>,
    /// When a document client's metadata was last fetched.
    pub fetched_at: Option<Timestamp>,
    /// Where a document client that offers `private_key_jwt` publishes the keys it signs its assertions with.
    #[serde(skip)]
    #[default]
    pub(crate) jwks_uri: Option<String>,
    /// Whether a document client must prove itself with a signed assertion, as its document offers nothing else.
    #[serde(skip)]
    #[default]
    pub(crate) requires_assertion: bool,
    /// When it was registered or first seen.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

/// A client just registered, with the one copy of its secret there will ever be, for a confidential one.
#[derive(Debug)]
#[non_exhaustive]
pub struct NewClient {
    /// The client as stored.
    pub client: Client,
    /// Its secret, to hand to whoever runs it. Show it once: it can't be read again.
    pub secret: Option<PlainSecret>,
}

/// A client about to be registered, from [`Client::public`] or [`Client::acting_for`]; awaiting it registers it.
///
/// Awaiting it fails with [`CLIENT_NAME_INVALID`] under `name`, or with [`REDIRECT_URIS_REQUIRED`] or
/// [`REDIRECT_URI_INVALID`] under `redirect_uris`, or when the client can't be stored.
#[derive(Debug)]
#[must_use = "a client is registered only when awaited"]
pub struct PendingClient {
    name: String,
    kind: ClientKind,
    redirect_uris: Vec<String>,
    holder: Option<Holder>,
}

impl Client {
    /// A public client, such as an agent that can't keep a secret, which may be sent back to `redirect_uris`: HTTPS
    /// addresses, or `http://localhost`, `http://127.0.0.1` or `http://[::1]` with a path, on any port.
    ///
    /// ```no_run
    /// # use laravel_rust_oauth::Client;
    /// # async fn example() -> laravel::Result<()> {
    /// let new = Client::public("Inspector", ["http://localhost/oauth/callback"]).await?;
    /// println!("client_id: {}", new.client.client_id);
    /// # Ok(())
    /// # }
    /// ```
    pub fn public(
        name: impl Into<String>,
        redirect_uris: impl IntoIterator<Item = impl Into<String>>,
    ) -> PendingClient {
        PendingClient {
            name: name.into(),
            kind: ClientKind::Public,
            redirect_uris: redirect_uris.into_iter().map(Into::into).collect(),
            holder: None,
        }
    }

    /// A confidential client acting for `holder`, such as a service account, which gets tokens with its secret and
    /// without a browser (`client_credentials`), as far as `holder` may give their scopes.
    ///
    /// ```no_run
    /// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
    /// # use laravel_rust_oauth::{Client, PlainSecret};
    /// # fn show_once(_: Option<PlainSecret>) {}
    /// # async fn register(account: ServiceAccount) -> laravel::Result<()> {
    /// let new = Client::acting_for(&account, "Nightly import")?.await?;
    /// show_once(new.secret);
    /// # Ok(())
    /// # }
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// When the holder's key doesn't fit a signed 64-bit integer.
    pub fn acting_for<H: HasApiTokens>(holder: &H, name: impl Into<String>) -> laravel::Result<PendingClient> {
        Ok(Self::acting_for_stored(Holder::of(holder)?, name))
    }

    /// A confidential client acting for the holder stored as `holder`, found by the console.
    pub(crate) fn acting_for_stored(holder: Holder, name: impl Into<String>) -> PendingClient {
        PendingClient {
            name: name.into(),
            kind: ClientKind::Confidential,
            redirect_uris: Vec::new(),
            holder: Some(holder),
        }
    }

    /// The confidential clients acting for `holder`, newest first.
    ///
    /// # Errors
    ///
    /// When they can't be read, or the holder's key doesn't fit a signed 64-bit integer.
    pub async fn acting_for_holder<H: HasApiTokens>(holder: &H) -> laravel::Result<Vec<Self>> {
        Client::query()
            .filter(Client::holder_type.eq(holder.holder_kind()))
            .filter(Client::holder_id.eq(stored_holder_id(holder)?))
            .order_by(Client::id.desc())
            .get()
            .await
    }

    /// Whether it is a confidential client acting for `holder`, such as before a page of the holder's changes it.
    #[must_use]
    pub fn is_acting_for<H: HasApiTokens>(&self, holder: &H) -> bool {
        self.holder()
            .is_some_and(|acting| Holder::of(holder).is_ok_and(|holder| holder == acting))
    }

    /// The client `client_id` names, registered or already seen. A `client_id` is printable ASCII (RFC 6749 Appendix
    /// A.1): one with any other character names no client, and never reaches the database, which refuses a NUL.
    pub(crate) async fn named(client_id: &str) -> laravel::Result<Option<Self>> {
        if !client_id.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
            return Ok(None);
        }

        Client::query().filter(Client::client_id.eq(client_id)).first().await
    }

    /// Whom a confidential client acts for.
    pub(crate) fn holder(&self) -> Option<Holder> {
        match (self.kind, &self.holder_type, self.holder_id) {
            (ClientKind::Confidential, Some(kind), Some(id)) => Some(Holder { kind: kind.clone(), id }),
            _ => None,
        }
    }

    /// Whether `secret` is a confidential client's own. A public or document client has none.
    pub(crate) fn has_secret(&self, secret: &str) -> bool {
        self.kind == ClientKind::Confidential && self.secret_hash.as_ref().is_some_and(|hash| hash.matches(secret))
    }

    /// Whether the client may be sent back to `redirect_uri`: one of its own, exactly, or on another port where its
    /// own is on a loopback address (RFC 8252 §7.3).
    pub(crate) fn may_redirect_to(&self, redirect_uri: &str) -> bool {
        self.redirect_uris
            .0
            .iter()
            .any(|own| redirect_matches(own, redirect_uri))
    }

    /// Gives a confidential client a new secret; the old one stops working at once.
    ///
    /// Tried up to three times when the database ends it for a conflict with another change at the same time, and only
    /// once inside a transaction of yours, which is yours to repeat. So are [`remove`](Self::remove) and
    /// [`remove_acting_for_holder`](Self::remove_acting_for_holder).
    ///
    /// # Errors
    ///
    /// `404` for a client that isn't confidential or was removed meanwhile, or when the secret can't be stored.
    pub async fn rotate_secret(&mut self) -> laravel::Result<PlainSecret> {
        laravel::abort_unless(self.kind == ClientKind::Confidential, 404)?;
        let (plain, hash) = secret::generate(SECRET_PREFIX)?;
        let itself = Client::query().filter(Client::id.eq(self.id));
        let mut attempt = 1;
        loop {
            let seen = Seen::given_to(vec![self.clone()]).await?;
            let rotated = Box::pin(db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
                let Attempt::Done(held) = seen.hold(&itself, attempt).await? else {
                    return Ok(Attempt::Again);
                };
                let Some(mut client) = held.clients.into_iter().next() else {
                    return Err(laravel::abort(404));
                };
                update!(client {
                    secret_hash: Some(hash.clone())
                })
                .await?;
                for grant in held.grants {
                    grant.revoke(RevokedBecause::SecretRotated).await?;
                }
                ClientSecretRotated {
                    client_id: client.client_id.clone(),
                    name: client.name.clone(),
                    holder_type: client.holder_type.clone(),
                    holder_id: client.holder_id,
                }
                .dispatch()
                .await?;

                Ok(Attempt::Done(client))
            }))
            .await?;
            if let Attempt::Done(client) = rotated {
                *self = client;
                return Ok(plain);
            }
            attempt += 1;
        }
    }

    /// Deletes the client: the grants people gave it end, with their tokens. Returns whether this call deleted it:
    /// `false` when it was gone already, such as removed by another request at the same moment.
    ///
    /// # Errors
    ///
    /// When it can't be deleted.
    pub async fn remove(self) -> laravel::Result<bool> {
        let itself = Client::query().filter(Client::id.eq(self.id));
        let mut attempt = 1;
        loop {
            let seen = Seen::given_to(vec![self.clone()]).await?;
            let removed = Box::pin(db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
                let Attempt::Done(held) = seen.hold(&itself, attempt).await? else {
                    return Ok(Attempt::Again);
                };
                let Some(client) = held.clients.into_iter().next() else {
                    return Ok(Attempt::Done(false));
                };
                for grant in held.grants {
                    grant.revoke(RevokedBecause::ClientRemoved).await?;
                }
                let deleted = client.deleted();
                client.delete().await?;
                deleted.dispatch().await?;

                Ok(Attempt::Done(true))
            }))
            .await?;
            if let Attempt::Done(removed) = removed {
                return Ok(removed);
            }
            attempt += 1;
        }
    }

    /// Deletes every confidential client acting for `holder` at once, such as before the holder's account goes: the
    /// grants people gave them end, with their tokens, and [`ClientDeleted`] is told for each client, as
    /// [`remove`](Self::remove) does for one. Returns how many clients there were.
    ///
    /// One transaction, and the same queries for one client as for many. Each grant given to them still ends on its
    /// own, as [`Grant::revoke`](crate::Grant::revoke) ends one, so every grant costs its queries as with `remove`.
    /// The clients are deleted together by key, not one model at a time: listeners of the framework's
    /// `Deleted<Client>` don't hear of them, those of [`ClientDeleted`] do.
    ///
    /// ```no_run
    /// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
    /// # use laravel_rust_oauth::Client;
    /// # async fn example(account: ServiceAccount) -> laravel::Result<()> {
    /// Client::remove_acting_for_holder(&account).await?;
    /// # Ok(())
    /// # }
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// When the clients can't be deleted, a listener of the events in the transaction fails, or the holder's key
    /// doesn't fit a signed 64-bit integer.
    pub async fn remove_acting_for_holder<H: HasApiTokens>(holder: &H) -> laravel::Result<u64> {
        Self::remove_acting_for(&Holder::of(holder)?).await
    }

    /// Deletes every client acting for the holder stored as `holder`, as
    /// [`remove_acting_for_holder`](Self::remove_acting_for_holder) does.
    pub(crate) async fn remove_acting_for(holder: &Holder) -> laravel::Result<u64> {
        let acting = Client::query()
            .filter(Client::holder_type.eq(holder.kind.as_str()))
            .filter(Client::holder_id.eq(holder.id));
        let mut attempt = 1;
        loop {
            let clients = acting.clone().get().await?;
            if clients.is_empty() {
                return Ok(0);
            }
            let seen = Seen::given_to(clients).await?;
            let removed = Box::pin(db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
                let Attempt::Done(held) = seen.hold(&acting, attempt).await? else {
                    return Ok(Attempt::Again);
                };
                for grant in held.grants {
                    grant.revoke(RevokedBecause::ClientRemoved).await?;
                }
                let ids = ids_of(&held.clients);
                let removed = Client::query().filter(Client::id.is_in(&ids)).delete().await?;
                for client in held.clients {
                    client.deleted().dispatch().await?;
                }

                Ok(Attempt::Done(removed))
            }))
            .await?;
            if let Attempt::Done(removed) = removed {
                return Ok(removed);
            }
            attempt += 1;
        }
    }

    /// What is told when the client is deleted.
    fn deleted(&self) -> ClientDeleted {
        ClientDeleted {
            client_id: self.client_id.clone(),
            name: self.name.clone(),
            holder_type: self.holder_type.clone(),
            holder_id: self.holder_id,
        }
    }
}

/// Clients, their unused codes and the grants given to them, read before the transaction that changes them, to know
/// what to lock.
struct Seen {
    clients: Vec<Client>,
    codes: Vec<i64>,
    grants: Vec<Grant>,
}

/// Clients and the grants given to them, locked.
struct Locked {
    clients: Vec<Client>,
    grants: Vec<Grant>,
}

impl Seen {
    async fn given_to(clients: Vec<Client>) -> laravel::Result<Self> {
        let codes = AuthorizationCode::unused_of(&with_codes(&clients)).await?;
        let grants = grants_of(&clients).get().await?;

        Ok(Self { clients, codes, grants })
    }

    /// Locks the clients `selected` finds now and their grants, in the order every change of a grant takes: the
    /// clients' unused codes, the grants' tokens and refresh tokens, the grants, then the clients.
    ///
    /// Codes and grants are read again under the clients' rows, where no new ones come any more. With one that isn't
    /// locked yet the change starts `Again`, unless this is its last `attempt`.
    async fn hold(&self, selected: &Builder<Client>, attempt: u32) -> laravel::Result<Attempt<Locked>> {
        let is_last = attempt >= LOCK_ATTEMPTS;
        if !AuthorizationCode::hold_unused(&self.codes).await? && !is_last {
            return Ok(Attempt::Again);
        }
        Grant::hold_all(&self.grants).await?;
        let clients = selected.clone().order_by(Client::id).lock_for_update().get().await?;
        if clients.is_empty() {
            return Ok(Attempt::Done(Locked {
                clients,
                grants: Vec::new(),
            }));
        }
        let grants = grants_of(&clients).order_by(Grant::id).lock_for_update().get().await?;
        let are_held = Grant::are_held(&self.grants, &grants)
            && AuthorizationCode::are_held(&self.codes, &with_codes(&self.clients)).await?;
        if !are_held && !is_last {
            return Ok(Attempt::Again);
        }

        Ok(Attempt::Done(Locked { clients, grants }))
    }
}

/// The keys of those of `clients` that get codes: a confidential client gets its tokens without one.
fn with_codes(clients: &[Client]) -> Vec<i64> {
    clients
        .iter()
        .filter(|client| client.kind != ClientKind::Confidential)
        .map(|client| client.id)
        .collect()
}

/// The grants given to `clients`.
fn grants_of(clients: &[Client]) -> Builder<Grant> {
    Grant::query().filter(Grant::oauth_client_id.is_in(ids_of(clients)))
}

fn ids_of(clients: &[Client]) -> Vec<i64> {
    clients.iter().map(|client| client.id).collect()
}

impl PendingClient {
    async fn register(self) -> laravel::Result<NewClient> {
        let name = self.name.trim().to_owned();
        if !is_name(&name) {
            invalid!(name => lang::get!(CLIENT_NAME_INVALID));
        }
        if self.kind == ClientKind::Public && self.redirect_uris.is_empty() {
            invalid!(redirect_uris => lang::get!(REDIRECT_URIS_REQUIRED));
        }
        if !self.redirect_uris.iter().all(|uri| is_redirect_uri(uri)) {
            invalid!(redirect_uris => lang::get!(REDIRECT_URI_INVALID));
        }
        let (secret, secret_hash) = match self.kind {
            ClientKind::Confidential => {
                let (plain, hash) = secret::generate(SECRET_PREFIX)?;
                (Some(plain), Some(hash))
            }
            _ => (None, None),
        };

        let client = Box::pin(db::transaction(async |_| {
            let client = create!(Client {
                client_id: format!("oauth_{}", random_token(24)?),
                name: name.clone(),
                kind: self.kind,
                secret_hash: secret_hash.clone(),
                redirect_uris: Json(self.redirect_uris.clone()),
                holder_type: self.holder.as_ref().map(|holder| holder.kind.clone()),
                holder_id: self.holder.as_ref().map(|holder| holder.id),
                fetched_at: None,
            })
            .await?;
            ClientRegistered {
                client_id: client.client_id.clone(),
                name: client.name.clone(),
                kind: client.kind,
                holder_type: client.holder_type.clone(),
                holder_id: client.holder_id,
            }
            .dispatch()
            .await?;

            Ok(client)
        }))
        .await?;

        Ok(NewClient { client, secret })
    }
}

impl IntoFuture for PendingClient {
    type Output = laravel::Result<NewClient>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.register())
    }
}

/// Whether `name` may name a client: 1 to 100 characters, none of them a control or format character.
pub(crate) fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= LONGEST_NAME
        && name.trim() == name
        && !name
            .chars()
            .any(|character| character.is_control() || is_invisible(character))
}

/// Characters that show as nothing or change the direction of what follows, which could make a name look like
/// another on the consent page.
fn is_invisible(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'
            ..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{2800}'
            | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}'
    )
}

/// The parameters the server adds to a redirect URI when it answers (RFC 6749 §4.1.2, RFC 9207): one already in the
/// registered URI would be answered twice, and the client might read the one it registered.
const ANSWERED: [&str; 6] = ["code", "state", "iss", "error", "error_description", "error_uri"];

/// Whether `uri` may be a redirect URI (OAuth 2.1 §2.3.1, MCP): absolute, HTTPS or HTTP on a loopback host, without
/// a fragment, user information or a parameter of the answer.
pub(crate) fn is_redirect_uri(uri: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(uri) else {
        return false;
    };
    let secure = match url.scheme() {
        "https" => url.host().is_some(),
        "http" => is_loopback(&url),
        _ => false,
    };

    let answered = url.query_pairs().any(|(name, _)| ANSWERED.contains(&name.as_ref()));

    secure
        && !answered
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str() == uri
}

fn is_loopback(url: &reqwest::Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Whether `asked` is the registered `own`: exactly, or with another port where `own` is HTTP on a loopback host.
pub(crate) fn redirect_matches(own: &str, asked: &str) -> bool {
    if own == asked {
        return true;
    }
    let (Ok(own), Ok(mut parsed)) = (reqwest::Url::parse(own), reqwest::Url::parse(asked)) else {
        return false;
    };
    if own.scheme() != "http" || !is_loopback(&own) || parsed.as_str() != asked {
        return false;
    }

    parsed.set_port(own.port()).is_ok() && parsed == own
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris_are_https_or_loopback_without_fragment_or_answer() {
        for uri in [
            "https://app.example.com/callback",
            "http://localhost:33418/callback",
            "http://127.0.0.1/callback",
            "http://[::1]:8080/callback",
            "https://example.com/callback?client=1",
        ] {
            assert!(is_redirect_uri(uri), "{uri}");
        }
        for uri in [
            "http://app.example.com/callback",
            "https://example.com/callback#fragment",
            "https://user:pw@example.com/callback",
            "javascript:alert(1)",
            "/callback",
            "HTTPS://example.com/callback",
            "https://example.com",
            "http://localhost.evil.com/callback",
            "https://example.com/callback?code=1",
            "https://example.com/callback?client=1&state=x",
            "https://example.com/callback?iss",
            "https://example.com/callback?error_description=x",
        ] {
            assert!(!is_redirect_uri(uri), "{uri}");
        }
    }

    #[test]
    fn a_redirect_matches_exactly_or_on_another_loopback_port() {
        assert!(redirect_matches(
            "https://app.example.com/cb",
            "https://app.example.com/cb"
        ));
        assert!(!redirect_matches(
            "https://app.example.com/cb",
            "https://app.example.com/cb/"
        ));
        assert!(!redirect_matches(
            "https://app.example.com/cb",
            "https://APP.example.com/cb"
        ));
        assert!(!redirect_matches(
            "https://app.example.com/cb",
            "https://app.example.com:444/cb"
        ));
        assert!(!redirect_matches(
            "https://app.example.com/cb",
            "https://app.example.com/cb?x=1"
        ));
        assert!(redirect_matches(
            "http://localhost/callback",
            "http://localhost:51234/callback"
        ));
        assert!(redirect_matches(
            "http://127.0.0.1:1/callback",
            "http://127.0.0.1:2/callback"
        ));
        assert!(!redirect_matches(
            "http://localhost/callback",
            "http://localhost:51234/other"
        ));
        assert!(!redirect_matches(
            "http://localhost/callback",
            "http://127.0.0.1:51234/callback"
        ));
        assert!(!redirect_matches(
            "http://localhost/callback",
            "https://localhost:51234/callback"
        ));
        assert!(!redirect_matches(
            "http://localhost/callback",
            "http://LOCALHOST:51234/callback"
        ));
    }

    #[test]
    fn names_are_short_and_show_what_they_are() {
        assert!(is_name("Claude Code"));
        assert!(is_name(&"a".repeat(LONGEST_NAME)));
        assert!(!is_name(&"a".repeat(LONGEST_NAME + 1)));
        assert!(!is_name(""));
        assert!(!is_name(" padded"));
        assert!(!is_name("tab\there"));
        assert!(!is_name("Claude\u{200B}Code"));
        assert!(!is_name("Safe\u{202E}edoC"));
    }
}
