//! Console commands, so clients can be registered and looked after without any page: in a deployment script, or by
//! the operator when a client has to go at once.

use laravel::console::{Console, command};

use crate::client::{Client, ClientKind};
use crate::grant;

/// Register a public client, such as an agent that can't keep a secret, and show its `client_id`.
#[command("oauth:client")]
pub async fn register(
    /// What people see on the consent page, such as "Claude Code".
    name: String,
    /// An address it may be sent back to after a consent; repeat it for more.
    #[arg(long = "redirect-uri", required = true)]
    redirect_uris: Vec<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    let new = Client::public(name, redirect_uris).await?;
    console.success(format!("Client {} registered. Its client_id:", new.client.name));
    console.line(&new.client.client_id);

    Ok(())
}

/// List the registered clients and those that described themselves.
#[command("oauth:clients")]
pub async fn list(console: &mut Console) -> laravel::Result<()> {
    let clients = Client::query().order_by(Client::id.asc()).get().await?;
    if clients.is_empty() {
        console.info("No clients yet.");
        return Ok(());
    }
    let rows: Vec<[String; 3]> = clients
        .into_iter()
        .map(|client| {
            let kind = match client.kind {
                ClientKind::Public => "public",
                ClientKind::Document => "document",
                ClientKind::Confidential => "confidential",
            };
            [client.client_id, client.name, kind.to_owned()]
        })
        .collect();
    console.table(["client_id", "Name", "Kind"], rows);

    Ok(())
}

/// Remove a client: the grants people gave it end, with their tokens.
#[command("oauth:delete-client")]
pub async fn delete(
    /// Its `client_id`.
    client_id: String,
    console: &mut Console,
) -> laravel::Result<()> {
    let Some(client) = Client::named(&client_id).await? else {
        return Err(laravel::abort_with(404, format!("There is no client `{client_id}`.")));
    };
    client.remove().await?;
    console.success(format!("Client {client_id} removed."));

    Ok(())
}

/// Give a confidential client a new secret and show it once; the old one and its token stop working at once.
#[command("oauth:rotate-secret")]
pub async fn rotate_secret(
    /// Its `client_id`.
    client_id: String,
    console: &mut Console,
) -> laravel::Result<()> {
    let Some(mut client) = Client::named(&client_id).await? else {
        return Err(laravel::abort_with(404, format!("There is no client `{client_id}`.")));
    };
    let secret = client.rotate_secret().await?;
    console.success(format!("Client {client_id} has a new secret. It is shown only now:"));
    console.line(secret.expose());

    Ok(())
}

/// Delete codes, refresh tokens and grants that can't be used any more.
#[command("oauth:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let deleted = grant::prune().await?;
    console.success(format!("{deleted} rows that can't be used any more deleted."));

    Ok(())
}
