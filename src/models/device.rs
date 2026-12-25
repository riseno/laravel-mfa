use laravel::model::model;
use laravel::time::Timestamp;

/// A browser that skips the challenge until `expires_at`: a random token in an encrypted cookie,
/// kept here as its HMAC under the app key.
///
/// ```no_run
/// use laravel_mfa::RememberedDevice;
///
/// # async fn example(user_id: i64) -> laravel::Result<()> {
/// for device in RememberedDevice::query().filter(RememberedDevice::user_id.eq(user_id)).get().await? {
///     println!("{} from {}, until {}", device.name, device.ip, device.expires_at);
/// }
/// # Ok(()) }
/// ```
#[model(table = "mfa_remembered_devices")]
#[non_exhaustive]
pub struct RememberedDevice {
    pub id: i64,
    /// The user's model, by its morph name, such as `user`: two user types may share an ID.
    pub user_type: String,
    pub user_id: i64,
    #[serde(skip)]
    pub token_hash: String,
    /// The browser's name, from its user agent, such as `Safari on macOS`.
    pub name: String,
    pub ip: String,
    pub expires_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
}
