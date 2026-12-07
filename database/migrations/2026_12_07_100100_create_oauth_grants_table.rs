use laravel::db::AnyTransaction;

// What a person allowed a client, once per consent: the scopes, the one resource, and the access token it holds now.
// A grant's refresh tokens and its access token end with it.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_grants", |table| {
            table.id();
            table.foreign_id("oauth_client_id").references("oauth_clients").cascade_on_delete();
            table.string("holder_type").length(32);
            table.big_integer("holder_id");
            table.string("resource").length(2048);
            table.jsonb("scopes");
            table.big_integer("api_token_id").nullable();
            table.timestamp("expires_at");
            table.timestamps();
            // Listed and counted per holder...
            table.index(["holder_type", "holder_id"]);
            // ...found when its access token is revoked elsewhere...
            table.index(["api_token_id"]);
            // ...and by its client, for a service's tokens and when the client changes.
            table.index(["oauth_client_id"]);
        })
        .await
}
