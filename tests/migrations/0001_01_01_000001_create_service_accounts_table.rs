use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("service_accounts", |table| {
            table.id();
            table.string("name");
            table.boolean("is_active").default(true);
        })
        .await
}
