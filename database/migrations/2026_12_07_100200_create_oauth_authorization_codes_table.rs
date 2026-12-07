use laravel::db::AnyTransaction;

// A code lives a minute and is used once. It stays after its use until pruned, so that it coming back revokes the
// grant it was exchanged for (RFC 9700 §4.2.4).
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_authorization_codes", |table| {
            table.id();
            table.string("code_hash").length(64).unique();
            table.foreign_id("oauth_client_id").references("oauth_clients").cascade_on_delete();
            table.string("holder_type").length(32);
            table.big_integer("holder_id");
            table.text("redirect_uri");
            table.string("code_challenge").length(43);
            table.string("resource").length(2048);
            table.jsonb("scopes");
            table.timestamp("expires_at");
            table.timestamp("used_at").nullable();
            table.foreign_id("oauth_grant_id").nullable().references("oauth_grants").null_on_delete();
            table.timestamps();
            table.index(["expires_at"]);
        })
        .await
}
