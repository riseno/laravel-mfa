use laravel::model::model;
use laravel::time::Timestamp;

/// One of a user's recovery codes, kept as its HMAC under the app key, and spent once:
/// `used_at` is set by the one `UPDATE` that finds it unused.
///
/// ```no_run
/// use laravel_mfa::RecoveryCode;
///
/// # async fn example(user_id: i64) -> laravel::Result<()> {
/// let unused = RecoveryCode::query()
///     .filter(RecoveryCode::user_id.eq(user_id) & RecoveryCode::used_at.is_null())
///     .count()
///     .await?;
/// # Ok(()) }
/// ```
#[model(table = "mfa_recovery_codes")]
#[non_exhaustive]
pub struct RecoveryCode {
    pub id: i64,
    /// The user's model, by its morph name, such as `user`: two user types may share an ID.
    pub user_type: String,
    pub user_id: i64,
    #[serde(skip)]
    pub code_hash: String,
    pub used_at: Option<Timestamp>,
    pub created_at: Timestamp,
}
