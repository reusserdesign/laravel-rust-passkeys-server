use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.uuid("id").primary();
            table.string("name");
            table.string("email").unique();
            table.string("password");
            table.remember_token();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("guests", |table| {
            table.ulid("id").primary();
            table.string("email").unique();
            table.string("password");
            table.remember_token();
            table.timestamps();
        })
        .await
}
