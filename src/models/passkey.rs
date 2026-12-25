use laravel::model::model;
use laravel::time::Timestamp;

/// One of a user's passkeys, with feature `passkeys`. `sign_count` moves by a compare-and-set,
/// so a cloned authenticator's replay is refused even when two servers verify at once.
///
/// ```no_run
/// use laravel_mfa::Passkey;
///
/// # async fn example(user_id: i64) -> laravel::Result<()> {
/// for passkey in Passkey::query().filter(Passkey::user_id.eq(user_id)).get().await? {
///     println!("{}, last used {:?}", passkey.name, passkey.last_used_at);
/// }
/// # Ok(()) }
/// ```
#[model(table = "mfa_passkeys")]
#[non_exhaustive]
pub struct Passkey {
    pub id: i64,
    /// The user's model, by its morph name, such as `user`: two user types may share an ID.
    pub user_type: String,
    pub user_id: i64,
    /// What the user called it, such as `MacBook`.
    pub name: String,
    /// The HMAC of the credential ID with the app key, in hex, unique across users.
    #[serde(skip)]
    pub credential_hash: String,
    /// The WebAuthn user handle the passkey was made for.
    #[serde(skip)]
    pub user_handle: String,
    /// The credential, as webauthn-rs serializes it.
    #[serde(skip)]
    pub passkey: String,
    pub sign_count: i64,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
