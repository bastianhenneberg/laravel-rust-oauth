//! A grant lives only as long as its access token: revoked anywhere, such as on the page of API tokens or with
//! every token of an account, the grant ends with it, so the client can't refresh its way back in. And what the
//! package keeps for a holder goes when the holder is deleted.

use laravel::event::{Event, listener};
use laravel_rust_api_tokens::events::{TokenHolderDeleted, TokensRevoked};

use crate::client::Client;
use crate::events::RevokedBecause;
use crate::grant::{AuthorizationCode, Grant};
use crate::holders::Holder;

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

    let codes = AuthorizationCode::query()
        .filter(AuthorizationCode::holder_type.eq(kind))
        .filter(AuthorizationCode::holder_id.eq(id));

    // The unused ones before the grants, as an exchange locks its code first; the used ones after them, as a grant that
    // ends clears its code's reference to it last. By their keys: MySQL and MariaDB lock every row a deletion looks at.
    let unused: Vec<i64> = codes
        .clone()
        .filter(AuthorizationCode::used_at.is_null())
        .get()
        .await?
        .iter()
        .map(|code| code.id)
        .collect();
    AuthorizationCode::query()
        .filter(AuthorizationCode::id.is_in(&unused))
        .delete()
        .await?;
    let grants = Grant::query()
        .filter(Grant::holder_type.eq(kind))
        .filter(Grant::holder_id.eq(id));
    for grant in grants.clone().get().await? {
        grant.revoke(RevokedBecause::HolderDeleted).await?;
    }
    // On MySQL and MariaDB the read above sees what the application's transaction saw first; a locking read finds a
    // grant that came since. Only now, as it locks the grants before their tokens.
    for grant in grants.lock_for_update().get().await? {
        grant.revoke(RevokedBecause::HolderDeleted).await?;
    }
    codes.delete().await?;
    Client::remove_acting_for(&Holder::new(kind, id)).await?;

    Ok(())
}
