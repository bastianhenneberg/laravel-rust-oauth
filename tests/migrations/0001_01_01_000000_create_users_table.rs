use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("password");
            table.remember_token();
            table.boolean("is_active").default(false);
            table.boolean("is_admin").default(false);
            table.timestamp("credentials_changed_at").nullable();
        })
        .await
}
