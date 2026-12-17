use laravel::db::Transaction;

/// Keeps `user_id` as text, for users keyed by UUIDs, ULIDs, or strings. The package runs it only
/// for such users.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("passkeys", |table| {
            table.string("user_id").change();
        })
        .await
}
