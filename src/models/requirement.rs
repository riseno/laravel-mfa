use laravel::model::model;
use laravel::time::Timestamp;

/// When MFA first became required of a user, in an organization or `0` outside one, so the grace
/// starts once, on whichever server sees them first: a unique index on `(user_id,
/// organization_id)` lets one insert in.
///
/// ```no_run
/// use laravel_mfa::MfaRequirement;
///
/// # async fn example(user_id: i64) -> laravel::Result<()> {
/// if let Some(requirement) = MfaRequirement::query().filter(MfaRequirement::user_id.eq(user_id)).first().await? {
///     println!("required since {}", requirement.required_at);
/// }
/// # Ok(()) }
/// ```
#[model(table = "mfa_requirements")]
#[non_exhaustive]
pub struct MfaRequirement {
    pub id: i64,
    /// The user's model, by its morph name, such as `user`: two user types may share an ID.
    pub user_type: String,
    pub user_id: i64,
    #[default]
    pub organization_id: i64,
    pub required_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
