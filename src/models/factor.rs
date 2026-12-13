use laravel::crypt::Encrypted;
use laravel::db;
use laravel::model::model;
use laravel::time::Timestamp;

use crate::Factor;

/// One user's factor: pending from `enable_*` until `confirm` takes its first code, then
/// confirmed. A user has one row per factor, by a unique index.
///
/// ```no_run
/// use laravel_mfa::{Factor, MfaFactor};
///
/// # async fn example() -> laravel::Result<()> {
/// let totp_users = MfaFactor::query()
///     .filter(MfaFactor::factor.eq(Factor::Totp) & MfaFactor::confirmed_at.is_not_null())
///     .count()
///     .await?;
/// # Ok(()) }
/// ```
#[model(table = "mfa_factors")]
#[non_exhaustive]
pub struct MfaFactor {
    pub id: i64,
    pub user_id: i64,
    pub factor: Factor,
    /// The TOTP secret, encrypted with the app key; `None` for the other factors.
    #[serde(skip)]
    pub secret: Option<Encrypted<String>>,
    /// When its first code came back; `None` while it's pending.
    pub confirmed_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl MfaFactor {
    /// `user_id`'s confirmed factors.
    pub(crate) fn confirmed(user_id: i64) -> db::Builder<Self> {
        Self::query().filter(Self::user_id.eq(user_id) & Self::confirmed_at.is_not_null())
    }
}
