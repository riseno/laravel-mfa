use laravel::model::model;
use laravel::time::Timestamp;

/// The email code a user was sent last, kept as its HMAC under the app key until `expires_at`.
/// A user has one: sending a code replaces the last, so only the newest works.
///
/// ```no_run
/// use laravel_mfa::EmailCode;
///
/// # async fn example(user_id: i64) -> laravel::Result<()> {
/// let waiting = EmailCode::query()
///     .filter(EmailCode::user_id.eq(user_id) & EmailCode::expires_at.gt(laravel::now()))
///     .exists()
///     .await?;
/// # Ok(()) }
/// ```
#[model(table = "mfa_email_codes")]
#[non_exhaustive]
pub struct EmailCode {
    pub id: i64,
    /// The user's model, by its morph name, such as `user`: two user types may share an ID.
    pub user_type: String,
    pub user_id: i64,
    #[serde(skip)]
    pub code_hash: String,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
}
