use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            let user_id = table.foreign_id("user_id");
            // A text key, such as a UUID, can't be referenced by a big integer: the
            // `change_passkeys_user_id_to_text` migration changes the column instead.
            if !crate::user_id::text_user_ids() {
                user_id.constrained().cascade_on_delete();
            }
            table.string("name");
            table.string("credential_id").unique();
            table.json("credential");
            table.timestamp("last_used_at").nullable();
            table.timestamps();

            table.index("user_id");
        })
        .await
}
