use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("operators", |table| {
            table.id();
            table.string("email").unique();
            table.string("password");
            table.string("remember_token").nullable();
            table.timestamps();
        })
        .await
}
