use laravel::db::AnyTransaction;

// Each use of a refresh token gives a new one and marks the old one rotated; a rotated one coming back means it was
// copied, and its grant ends (OAuth 2.1 §4.3.1).
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_refresh_tokens", |table| {
            table.id();
            table.string("token_hash").length(64).unique();
            table.foreign_id("oauth_grant_id").references("oauth_grants").cascade_on_delete();
            table.timestamp("expires_at");
            table.timestamp("rotated_at").nullable();
            table.timestamps();
            table.index(["oauth_grant_id"]);
        })
        .await
}
