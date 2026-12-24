//! Events the package dispatches when clients are registered or removed and when people give or lose access.
//!
//! For the application's listeners, such as an audit log. None carries a secret, a code or a token.
//!
//! Each is dispatched inside the transaction that makes the change. Listen with `#[listener(at_dispatch)]` to act in
//! that transaction, so the change and what the listener writes are kept or undone together. An exchange of a code, a
//! token request, a refresh or the end of a grant starts again when the database ends it for a conflict, such as a
//! deadlock, and such a listener runs once more: what it did outside the database, such as a mail sent or a request to
//! another service, isn't undone. Do such things in a listener without `at_dispatch`, which runs after the commit. None
//! says who acted: a listener reads that from where it runs, as the request, command or job.

use laravel::event::Event;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::ClientKind;

/// A client was registered by the application.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct ClientRegistered {
    /// What it calls itself towards the server.
    pub client_id: String,
    /// Its name.
    pub name: String,
    /// How it proves itself.
    pub kind: ClientKind,
    /// What kind of holder a confidential client acts for.
    pub holder_type: Option<String>,
    /// Whom a confidential client acts for.
    pub holder_id: Option<i64>,
}

/// A confidential client got a new secret; the old one stopped working, and so did the token it held.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct ClientSecretRotated {
    /// What it calls itself towards the server.
    pub client_id: String,
    /// Its name.
    pub name: String,
    /// What kind of holder a confidential client acts for.
    pub holder_type: Option<String>,
    /// Whom a confidential client acts for.
    pub holder_id: Option<i64>,
}

/// A client was removed, and with it every grant it had.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct ClientDeleted {
    /// What it called itself towards the server.
    pub client_id: String,
    /// Its name.
    pub name: String,
    /// What kind of holder a confidential client acts for.
    pub holder_type: Option<String>,
    /// Whom a confidential client acts for.
    pub holder_id: Option<i64>,
}

/// A client got access: a person's consent was exchanged for tokens, or a confidential client got its first token.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct AccessGranted {
    /// The grant's key.
    pub grant_id: i64,
    /// What the client calls itself towards the server.
    pub client_id: String,
    /// The client's name.
    pub client_name: String,
    /// What kind of holder the client acts for.
    pub holder_type: String,
    /// Whom it acts for.
    pub holder_id: i64,
    /// The scopes it got.
    pub scopes: Vec<String>,
    /// The one resource its tokens open.
    pub resource: String,
    /// When the grant ends at the latest.
    pub expires_at: Timestamp,
}

/// A grant ended before its time, and with it the client's tokens.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct GrantRevoked {
    /// The grant's key.
    pub grant_id: i64,
    /// What the client calls itself towards the server.
    pub client_id: String,
    /// The client's name.
    pub client_name: String,
    /// What kind of holder the client acted for.
    pub holder_type: String,
    /// Whom it acted for.
    pub holder_id: i64,
    /// Why it ended.
    pub reason: RevokedBecause,
}

/// Why a grant ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RevokedBecause {
    /// Its holder or someone looking after it ended it.
    Revoked,
    /// The client asked for it to end (RFC 7009).
    ClientAsked,
    /// Its access token was revoked elsewhere, such as on the page of API tokens.
    TokenRevoked,
    /// A refresh token used before came back: it was copied, so everything issued from it ends.
    RefreshTokenReused,
    /// An authorization code used before came back: it was intercepted, so what it gave ends.
    CodeReused,
    /// Its client was removed.
    ClientRemoved,
    /// Its client got a new secret: whoever held the old one is out.
    SecretRotated,
    /// Whoever gave it was deleted.
    HolderDeleted,
    /// It was given before its holder's credentials last changed, such as before a new password (RFC 9700 §4.14.2),
    /// and its refresh token came back.
    CredentialsChanged,
}
