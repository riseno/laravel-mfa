use laravel::crypt::Encrypted;
use laravel::db;
use laravel::model::model;
use laravel::time::Timestamp;

use crate::Factor;
use crate::models::user::Owner;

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
    /// The user's model, by its morph name, such as `user`: two user types may share an ID.
    pub user_type: String,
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
    /// `owner`'s factors, pending and confirmed.
    pub(crate) fn of(owner: Owner) -> db::Builder<Self> {
        Self::query().filter(Self::user_type.eq(owner.user_type) & Self::user_id.eq(owner.user_id))
    }

    /// `owner`'s confirmed factors.
    pub(crate) fn confirmed(owner: Owner) -> db::Builder<Self> {
        Self::of(owner).filter(Self::confirmed_at.is_not_null())
    }
}
