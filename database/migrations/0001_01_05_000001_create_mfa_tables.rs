use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    // A user's TOTP or email factor, pending until `confirm()` takes its first code. One of each
    // per user, so two setup pages racing make one row.
    tx.schema()
        .create("mfa_factors", |table| {
            table.id();
            table.big_integer("user_id");
            table.string("factor").length(20);
            table.text("secret").nullable();
            table.timestamp("confirmed_at").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamps();
            table.unique(["user_id", "factor"]);
        })
        .await?;
    // Keyed digests, never the codes. Spent by the one `UPDATE .. WHERE used_at IS NULL` that
    // changes the row.
    tx.schema()
        .create("mfa_recovery_codes", |table| {
            table.id();
            table.big_integer("user_id");
            table.string("code_hash").length(64);
            table.timestamp("used_at").nullable();
            table.timestamp("created_at");
            table.unique(["user_id", "code_hash"]);
        })
        .await?;
    // Each TOTP step or email code a user passed with: the insert that loses the unique index is
    // the replay, on any server.
    tx.schema()
        .create("mfa_used_codes", |table| {
            table.id();
            table.big_integer("user_id");
            table.string("factor").length(20);
            table.string("code").length(64);
            table.timestamp("used_at").index();
            table.unique(["user_id", "factor", "code"]);
        })
        .await?;
    // The one email code a user may have out: a new one replaces it.
    tx.schema()
        .create("mfa_email_codes", |table| {
            table.id();
            table.big_integer("user_id").unique();
            table.string("code_hash").length(64);
            table.timestamp("expires_at");
            table.timestamp("created_at");
        })
        .await?;
    // `passkey` is webauthn-rs's serialised credential; the credential ID's digest finds it.
    tx.schema()
        .create("mfa_passkeys", |table| {
            table.id();
            table.big_integer("user_id").index();
            table.string("name");
            table.string("credential_hash").length(64).unique();
            table.string("user_handle").length(36);
            table.text("passkey");
            table.big_integer("sign_count").default(0);
            table.timestamp("last_used_at").nullable();
            table.timestamps();
        })
        .await?;
    // The cookie holds the token; the table its digest.
    tx.schema()
        .create("mfa_remembered_devices", |table| {
            table.id();
            table.big_integer("user_id").index();
            table.string("token_hash").length(64).unique();
            table.string("name");
            table.string("ip").length(45);
            table.timestamp("expires_at");
            table.timestamp("last_used_at").nullable();
            table.timestamp("created_at");
        })
        .await?;
    // When a requirement first held for a user, where the grace starts. `organization_id` is 0
    // outside an organization, so the unique index covers it: a NULL would let two rows in.
    tx.schema()
        .create("mfa_requirements", |table| {
            table.id();
            table.big_integer("user_id");
            table.big_integer("organization_id").default(0);
            table.timestamp("required_at");
            table.timestamps();
            table.unique(["user_id", "organization_id"]);
        })
        .await
}
