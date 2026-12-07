//! A grant lives only as long as its access token: revoked anywhere, such as on the page of API tokens or with
//! every token of an account, the grant ends with it, so the client can't refresh its way back in. And what the
//! package keeps for a holder goes when the holder is deleted.

use laravel::event::{Event, listener};
use laravel_rust_api_tokens::events::{TokenHolderDeleted, TokensRevoked};

use crate::client::Client;
use crate::events::RevokedBecause;
use crate::grant::{AuthorizationCode, Grant};

#[listener(at_dispatch)]
async fn end_grants_of_revoked_tokens(event: Event<TokensRevoked>) -> laravel::Result<()> {
    let ids: Vec<i64> = event.tokens.iter().map(|token| token.id).collect();
    for grant in Grant::query().filter(Grant::api_token_id.is_in(&ids)).get().await? {
        grant.revoke(RevokedBecause::TokenRevoked).await?;
    }

    Ok(())
}

#[listener(at_dispatch)]
async fn forget_a_deleted_holder(event: Event<TokenHolderDeleted>) -> laravel::Result<()> {
    let (kind, id) = (event.holder_type.as_str(), event.holder_id);

    for grant in Grant::query()
        .filter(Grant::holder_type.eq(kind))
        .filter(Grant::holder_id.eq(id))
        .get()
        .await?
    {
        grant.revoke(RevokedBecause::HolderDeleted).await?;
    }
    for client in Client::query()
        .filter(Client::holder_type.eq(kind))
        .filter(Client::holder_id.eq(id))
        .get()
        .await?
    {
        client.remove().await?;
    }
    AuthorizationCode::query()
        .filter(AuthorizationCode::holder_type.eq(kind))
        .filter(AuthorizationCode::holder_id.eq(id))
        .delete()
        .await?;

    Ok(())
}
