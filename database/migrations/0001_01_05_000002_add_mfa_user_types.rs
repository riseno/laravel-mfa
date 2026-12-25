use laravel::db::Transaction;

use crate::service_provider::Settings;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    // The rows 0.3 wrote are the provider's users'.
    let user_type = laravel::resolve::<Settings>().await?.user_type;
    for (name, unique) in [
        ("mfa_factors", &["user_id", "factor"][..]),
        ("mfa_recovery_codes", &["user_id", "code_hash"]),
        ("mfa_used_codes", &["user_id", "factor", "code"]),
        ("mfa_email_codes", &["user_id"]),
        ("mfa_requirements", &["user_id", "organization_id"]),
    ] {
        tx.schema()
            .alter(name, |table| {
                table.string("user_type").default(user_type);
                table.drop_unique(unique);
                table.unique([&["user_type"], unique].concat());
            })
            .await?;
    }
    // Their unique indexes are on a credential's and a token's digest, which no two users share.
    for name in ["mfa_passkeys", "mfa_remembered_devices"] {
        tx.schema()
            .alter(name, |table| {
                table.string("user_type").default(user_type);
            })
            .await?;
    }
    // The keys `mfa:rekey` keeps, each encrypted under the app key.
    tx.schema()
        .create("mfa_previous_keys", |table| {
            table.id();
            table.text("previous_key");
            table.timestamp("created_at");
        })
        .await
}
