//! Recovery codes: ten one-time codes for when the user's other factors are out of reach.

use laravel::db::{self, col, values};

use crate::factors::crypto::{self, CODE_ALPHABET};
use crate::models::user::Owner;
use crate::{HasMfa, RecoveryCode, RecoveryCodeUsed, RecoveryCodesGenerated, UserMfa};

impl<U: HasMfa> UserMfa<'_, U> {
    /// Ten new recovery codes, such as `K7Q2M-9XAB4`, replacing any the user had, each good for
    /// one challenge. Show them once: only their HMACs are kept, so they can't be shown again.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// let codes = user.mfa().generate_recovery_codes().await?;
    /// assert_eq!(codes.len(), 10);
    /// # Ok(()) }
    /// ```
    pub async fn generate_recovery_codes(&self) -> laravel::Result<Vec<String>> {
        let owner = self.owner();
        let Owner { user_type, user_id } = owner;
        let key = U::META.key.get(self.user);
        let codes = (0..10)
            .map(|_| {
                let code = crypto::random_string(CODE_ALPHABET, 10)?;
                Ok(format!("{}-{}", &code[..5], &code[5..]))
            })
            .collect::<laravel::Result<Vec<_>>>()?;
        let now = laravel::now().timestamp();
        let rows = codes
            .iter()
            .map(|code| {
                Ok(values! {
                    user_type: user_type,
                    user_id: user_id,
                    code_hash: crypto::digest(code)?,
                    created_at: now,
                })
            })
            .collect::<laravel::Result<Vec<_>>>()?;
        db::transaction_with_attempts(3, async |tx| {
            // The user's row, locked, puts two servers' calls one after the other, so the second
            // deletes the first's codes instead of keeping both sets. SQLite has no row locks, and
            // a read first would keep the delete from taking its one write lock, which serializes
            // the calls there.
            if tx.driver() != db::Driver::Sqlite {
                db::table(U::META.table)
                    .select([U::META.key.name()])
                    .filter(col(U::META.key.name()).eq(*key))
                    .lock_for_update()
                    .first::<U::Key>()
                    .await?;
            }
            unused_or_used(owner).delete().await?;
            db::table("mfa_recovery_codes").insert(rows.clone()).await?;
            RecoveryCodesGenerated { user_type, user_id }
                .dispatch()
                .await
        })
        .await?;
        Ok(codes)
    }

    /// How many of the user's recovery codes are unused.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// if user.mfa().recovery_codes_left().await? < 3 {
    ///     // suggest generating new ones
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn recovery_codes_left(&self) -> laravel::Result<u64> {
        unused(self.owner()).count().await
    }
}

fn unused_or_used(owner: Owner) -> db::Builder<RecoveryCode> {
    RecoveryCode::query().filter(
        RecoveryCode::user_type.eq(owner.user_type) & RecoveryCode::user_id.eq(owner.user_id),
    )
}

fn unused(owner: Owner) -> db::Builder<RecoveryCode> {
    unused_or_used(owner).filter(RecoveryCode::used_at.is_null())
}

/// Whether `code` is one of `owner`'s unused recovery codes, spending it with an `UPDATE ..
/// WHERE used_at IS NULL` that one server's call changes, and dispatching `RecoveryCodeUsed`.
pub(crate) async fn verify(owner: Owner, code: &str) -> laravel::Result<bool> {
    let code = code.trim().to_uppercase();
    let Some(row) = unused(owner)
        .filter(RecoveryCode::code_hash.is_in(crypto::stored_digests(&code).await?))
        .first()
        .await?
    else {
        return Ok(false);
    };
    db::transaction(async |_| {
        let spent = RecoveryCode::query()
            .filter(RecoveryCode::id.eq(row.id) & RecoveryCode::used_at.is_null())
            .update_values(values! { used_at: laravel::now().timestamp() })
            .await?
            == 1;
        if spent {
            let left = unused(owner).count().await?;
            let Owner { user_type, user_id } = owner;
            RecoveryCodeUsed {
                user_type,
                user_id,
                left,
            }
            .dispatch()
            .await?;
        }
        Ok(spent)
    })
    .await
}
