use laravel::db::{self, values};
use laravel::model::model;
use laravel::time::Timestamp;

use crate::Factor;

/// A TOTP factor's time step or an email code's digest that passed, kept so it can't pass again.
/// Its unique index on `(user_id, factor, code)` lets one server's insert in.
///
/// ```no_run
/// use laravel_mfa::{Factor, UsedCode};
///
/// # async fn example(user_id: i64) -> laravel::Result<()> {
/// let used = UsedCode::query()
///     .filter(UsedCode::user_id.eq(user_id) & UsedCode::factor.eq(Factor::Totp))
///     .count()
///     .await?;
/// # Ok(()) }
/// ```
#[model(table = "mfa_used_codes")]
#[non_exhaustive]
pub struct UsedCode {
    pub id: i64,
    pub user_id: i64,
    pub factor: Factor,
    /// The TOTP factor's row and time step, as `"{factor_id}:{step}"`, or the email code's digest.
    pub code: String,
    pub used_at: Timestamp,
}

impl UsedCode {
    /// Spend `code` of `user_id`'s `factor`: `true` for the one call that spends it, on whichever
    /// server, and `false` for every other.
    ///
    /// ```no_run
    /// use laravel_mfa::{Factor, UsedCode};
    ///
    /// # async fn example() -> laravel::Result<()> {
    /// assert!(UsedCode::spend(1, Factor::Totp, "7:59000001").await?);
    /// assert!(!UsedCode::spend(1, Factor::Totp, "7:59000001").await?);
    /// # Ok(()) }
    /// ```
    pub async fn spend(user_id: i64, factor: Factor, code: &str) -> laravel::Result<bool> {
        let inserted = db::table("mfa_used_codes")
            .insert_or_ignore(values! {
                user_id: user_id,
                factor: factor,
                code: code,
                used_at: laravel::now().timestamp(),
            })
            .await?;
        Ok(inserted == 1)
    }
}
