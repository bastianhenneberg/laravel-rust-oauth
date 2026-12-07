use laravel::db::AnyTransaction;

// A client is known before it signs anyone in: registered by the application, with a secret when it acts for a
// holder of its own (client credentials), or described by a metadata document at the URL that is its `client_id`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_clients", |table| {
            table.id();
            table.string("client_id").unique();
            table.string("name");
            table.string("kind").length(16);
            table.string("secret_hash").length(64).nullable();
            table.jsonb("redirect_uris");
            table.string("holder_type").length(32).nullable();
            table.big_integer("holder_id").nullable();
            table.timestamp("fetched_at").nullable();
            table.timestamps();
            // The clients acting for a holder are listed per holder.
            table.index(["holder_type", "holder_id"]);
        })
        .await
}
