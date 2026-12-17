//! Console commands, so clients can be registered and looked after without any page: in a deployment script, or by
//! the operator when a client has to go at once.

use laravel::console::{Console, command};

use crate::client::{Client, ClientKind};
use crate::grant;
use crate::holders::{Holder, Holders};

/// Register a client and show its `client_id`: a public one, such as an agent that can't keep a secret, with the
/// addresses it may be sent back to, or a confidential one acting for a holder, such as a service account, whose
/// secret is shown once.
#[command("oauth:client")]
pub async fn register(
    /// What people see on the consent page, such as "Claude Code".
    name: String,
    /// An address it may be sent back to after a consent; repeat it for more.
    #[arg(
        long = "redirect-uri",
        required_unless_present = "acting_for",
        conflicts_with = "acting_for"
    )]
    redirect_uris: Vec<String>,
    /// The holder a confidential client acts for, as its kind and key, such as `service_account:7`.
    #[arg(long = "acting-for")]
    acting_for: Option<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    let Some(acting_for) = acting_for else {
        let new = Client::public(name, redirect_uris).await?;
        console.success(format!("Client {} registered. Its client_id:", new.client.name));
        console.line(&new.client.client_id);
        return Ok(());
    };

    let holder = holder_named(&acting_for).await?;
    let new = Client::acting_for_stored(holder, name).await?;
    console.success(format!("Client {} registered. Its client_id:", new.client.name));
    console.line(&new.client.client_id);
    if let Some(secret) = new.secret {
        console.success("Its secret, shown only now:");
        console.line(secret.expose());
    }

    Ok(())
}

/// The holder `kind:key` names, if the application lets clients act for it and it exists.
async fn holder_named(acting_for: &str) -> laravel::Result<Holder> {
    let unknown = || laravel::abort_with(404, format!("There is no holder `{acting_for}` a client may act for."));
    let Ok(holder) = acting_for.parse::<Holder>() else {
        return Err(laravel::abort_with(
            422,
            format!("`{acting_for}` isn't a kind and key, such as `service_account:7`."),
        ));
    };
    let Some(services) = laravel::resolve::<Holders>().await?.services else {
        return Err(unknown());
    };
    if !(services.exists)(holder.clone()).await? {
        return Err(unknown());
    }

    Ok(holder)
}

/// List the registered clients and those that described themselves.
#[command("oauth:clients")]
pub async fn list(console: &mut Console) -> laravel::Result<()> {
    let clients = Client::query().order_by(Client::id.asc()).get().await?;
    if clients.is_empty() {
        console.info("No clients yet.");
        return Ok(());
    }
    let rows: Vec<[String; 4]> = clients
        .into_iter()
        .map(|client| {
            let kind = match client.kind {
                ClientKind::Public => "public",
                ClientKind::Document => "document",
                ClientKind::Confidential => "confidential",
            };
            let acting_for = client.holder().map_or_else(String::new, |holder| holder.to_string());
            [client.client_id, client.name, kind.to_owned(), acting_for]
        })
        .collect();
    console.table(["client_id", "Name", "Kind", "Acting for"], rows);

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

/// Delete codes, refresh tokens and grants that can't be used any more, and clients described by a document that
/// nobody connected for a day or the time the application set. Scheduled daily by the package.
#[command("oauth:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let deleted = in_own_task(grant::prune).await?;
    console.success(format!("{deleted} rows that can't be used any more deleted."));

    Ok(())
}

/// Starts `work` in a task of its own, which begins at the foot of a thread's stack, and waits for it. The scheduler
/// runs a command deep in its own frames, which in a debug build of laravel-rust 0.4 take most of the 2 MiB of a
/// runtime's or a test's thread. The work's future is made and boxed only in the new task: made here, it would take a
/// frame of its size on the deep stack first.
async fn in_own_task<T, Work>(work: impl FnOnce() -> Work + Send + 'static) -> laravel::Result<T>
where
    T: Send + 'static,
    Work: Future<Output = laravel::Result<T>> + Send + 'static,
{
    laravel::task::spawn(async move { Box::pin(work()).await }).await?
}
