use laravel::db::Transaction;

// A document client may prove itself with an assertion it signs (`private_key_jwt`): the server keeps where it
// publishes its keys, and whether it offers nothing else.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("oauth_clients", |table| {
            table.string("jwks_uri").nullable();
            table.boolean("requires_assertion").default(false);
        })
        .await
}
