use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("service_accounts", |table| {
            table.id();
            table.string("name");
            table.boolean("is_active").default(true);
        })
        .await
}
