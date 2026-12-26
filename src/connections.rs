//! The page of connected agents: the clients the signed-in person allowed to act for them, and the button that ends
//! each at once. `index` and `destroy`.
//!
//! [`connections_of`] and [`disconnect`] do the same for any holder, such as for a tool of the application's MCP
//! server.
//!
//! A client that asks for JSON gets JSON from both: the grants, and `204` after ending one. Without the `ui` feature
//! every client gets JSON. With it, a browser gets the page, and after ending a grant the page gets `flash.toast`:
//! `{ "type": "success", "message": "oauth.disconnected" }`, a key of the package's own wording.
#![expect(
    clippy::missing_errors_doc,
    reason = "route handlers: their errors become HTTP responses, not something a caller handles"
)]

use std::collections::HashMap;

use laravel::http::NoContent;
#[cfg(feature = "ui")]
use laravel::inertia;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_api_tokens::{HasApiTokens, Text, stored_holder_id};
use serde::Serialize;

use crate::client::{Client, ClientKind};
use crate::events::RevokedBecause;
use crate::grant::Grant;
use crate::holders::{Holder, Holders, Person};
use crate::settings::Settings;

/// The signed-in person.
async fn signed_in(request: &Request) -> laravel::Result<Person> {
    let holders = *laravel::resolve::<Holders>().await?;
    let person = (holders.signed_in)(request, &[]).await?;

    person.ok_or_else(|| laravel::abort(401))
}

/// An agent a holder connected: a grant with its client's name.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthConnection"))]
#[non_exhaustive]
pub struct Connection {
    /// The grant's key, which [`disconnect`] takes.
    pub id: i64,
    /// The client's name.
    pub client: String,
    /// For a client described by its metadata document, the host that published it.
    pub host: Option<String>,
    /// What the holder allowed it.
    pub scopes: Vec<Scope>,
    /// When the holder agreed.
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    pub created_at: Timestamp,
    /// When the client last got a token.
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    pub used_at: Timestamp,
    /// When the holder has to agree again.
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    pub expires_at: Timestamp,
}

/// A scope of a connection, with its label, as the provider's scopes name it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthScope"))]
#[non_exhaustive]
pub struct Scope {
    /// The scope as a client asks for it, such as `profile`.
    pub name: String,
    /// Its label in English, which the page translates; none for a scope the application no longer offers.
    #[cfg_attr(feature = "typescript", ts(type = "string | null"))]
    pub label: Option<Text>,
}

/// A connection as the page lists it, with where to end it.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthListedConnection"))]
struct Listed {
    #[serde(flatten)]
    connection: Connection,
    /// Where the button sends `DELETE` to end it.
    disconnect: String,
}

/// The page of the agents the signed-in person connected.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/oauth/connections/Index")]
struct ConnectionsPage {
    /// The connected agents, newest first.
    connections: Vec<Listed>,
    /// How many agents one person may connect at a time.
    limit: u64,
}

/// The agents `holder` connected, newest first, in two queries whatever their number, without those connected before
/// its [`tokens_valid_since`](HasApiTokens::tokens_valid_since): they get no token any more.
///
/// # Errors
///
/// When the grants or their clients can't be read, or `holder` has no stored key.
pub async fn connections_of<H: HasApiTokens>(holder: &H) -> laravel::Result<Vec<Connection>> {
    connected(&Holder::of(holder)?, holder.tokens_valid_since().await?).await
}

/// Ends the grant `id` of `holder` with its tokens, as the page's button does; `false` when `holder` has no grant
/// with that key, or it ended at the same moment another way.
///
/// Tried again when the database ends it for a conflict, as [`Grant::revoke`] is.
///
/// # Errors
///
/// When the grant can't be read or ended, or `holder` has no stored key.
pub async fn disconnect<H: HasApiTokens>(holder: &H, id: i64) -> laravel::Result<bool> {
    let Some(grant) = Grant::query()
        .filter(Grant::id.eq(id))
        .filter(Grant::holder_type.eq(holder.holder_kind()))
        .filter(Grant::holder_id.eq(stored_holder_id(holder)?))
        .first()
        .await?
    else {
        return Ok(false);
    };

    grant.revoke(RevokedBecause::Revoked).await
}

async fn connected(holder: &Holder, valid_since: Option<Timestamp>) -> laravel::Result<Vec<Connection>> {
    let settings = laravel::resolve::<Settings>().await?;
    let grants = Grant::given_by(holder, valid_since).await?;
    let client_ids: Vec<i64> = grants.iter().map(|grant| grant.oauth_client_id).collect();
    let clients: HashMap<i64, Client> = Client::query()
        .filter(Client::id.is_in(&client_ids))
        .get()
        .await?
        .into_iter()
        .map(|client| (client.id, client))
        .collect();

    let mut connections = Vec::with_capacity(grants.len());
    for grant in grants {
        let client = clients.get(&grant.oauth_client_id);
        connections.push(Connection {
            id: grant.id,
            client: client.map_or_default(|client| client.name.clone()),
            host: client
                .filter(|client| client.kind == ClientKind::Document)
                .and_then(|client| crate::document::host(&client.client_id)),
            scopes: grant
                .scopes
                .0
                .iter()
                .map(|name| Scope {
                    label: settings.scope(name).map(|scope| scope.label()),
                    name: name.clone(),
                })
                .collect(),
            created_at: grant.created_at,
            used_at: grant.updated_at,
            expires_at: grant.expires_at,
        });
    }

    Ok(connections)
}

/// `GET /oauth/connections`: the agents the signed-in person connected, newest first.
pub async fn index(request: Request) -> laravel::Result<Response> {
    let person = signed_in(&request).await?;
    let connections = connected(&person.holder, person.tokens_valid_since)
        .await?
        .into_iter()
        .map(|connection| {
            Ok(Listed {
                disconnect: route!(destroy, connection.id)?,
                connection,
            })
        })
        .collect::<laravel::Result<Vec<_>>>()?;

    #[cfg(feature = "ui")]
    if !request.wants_json() {
        let settings = laravel::resolve::<Settings>().await?;
        return Ok(ConnectionsPage {
            connections,
            limit: settings.max_grants_per_holder,
        }
        .render()
        .into_response());
    }

    Ok(Json(connections).into_response())
}

/// `DELETE /oauth/connections/{grant}`: ends one of the signed-in person's grants, with its tokens. Another's answers
/// `404`.
pub async fn destroy(grant: Grant, request: Request) -> laravel::Result<Response> {
    let person = signed_in(&request).await?;
    laravel::abort_unless(grant.holder() == person.holder, 404)?;
    grant.revoke(RevokedBecause::Revoked).await?;

    #[cfg(feature = "ui")]
    if !request.wants_json() {
        inertia::flash(
            "toast",
            Success {
                message: "oauth.disconnected",
            },
        )?;
        return Ok(redirect!(index).into_response());
    }

    Ok(NoContent.into_response())
}

/// A toast as the application shows it: `{ "type": "success", "message": … }`.
#[cfg(feature = "ui")]
#[derive(Serialize)]
#[serde(tag = "type", rename = "success")]
struct Success {
    message: &'static str,
}
