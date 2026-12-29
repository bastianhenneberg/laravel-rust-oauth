use laravel::db::Transaction;

// MySQL and MariaDB lock every row a deletion looks at, without an index those of everyone: a person who is deleted met
// whoever signed in at the same moment, and `prune` every refresh.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("oauth_authorization_codes", |table| {
            table.index(["holder_type", "holder_id"]);
        })
        .await?;
    tx.schema()
        .alter("oauth_refresh_tokens", |table| {
            table.index(["expires_at"]);
        })
        .await
}
