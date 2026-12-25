//! What the package dispatches. Each is dispatched inside the transaction that made it so, and
//! its listeners run once that commits, never for one that rolled back.

use laravel::event::Event;

use crate::Factor;

/// A user's factor was confirmed: `confirm` took its first code, or the first passkey was added.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::FactorEnabled;
///
/// #[listener]
/// pub async fn audit(event: Event<FactorEnabled>) -> laravel::Result<()> {
///     println!("user {} enabled {:?}", event.user_id, event.factor);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct FactorEnabled {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
    pub factor: Factor,
}

/// A user's factor was disabled, or their last passkey removed.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::FactorDisabled;
///
/// #[listener]
/// pub async fn audit(event: Event<FactorDisabled>) -> laravel::Result<()> {
///     println!("user {} disabled {:?}", event.user_id, event.factor);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct FactorDisabled {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
    pub factor: Factor,
}

/// A user's recovery codes were made, replacing any they had.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::RecoveryCodesGenerated;
///
/// #[listener]
/// pub async fn audit(event: Event<RecoveryCodesGenerated>) -> laravel::Result<()> {
///     println!("user {} has new recovery codes", event.user_id);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct RecoveryCodesGenerated {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
}

/// A recovery code passed the challenge. `left` is how many the user has unused.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::RecoveryCodeUsed;
///
/// #[listener]
/// pub async fn warn(event: Event<RecoveryCodeUsed>) -> laravel::Result<()> {
///     if event.left < 3 {
///         println!("user {} has {} recovery codes left", event.user_id, event.left);
///     }
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct RecoveryCodeUsed {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
    pub left: u64,
}

/// A user passed the second step: a code, a passkey, or a passwordless sign-in.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::ChallengePassed;
///
/// #[listener]
/// pub async fn audit(event: Event<ChallengePassed>) -> laravel::Result<()> {
///     println!("user {} passed with {:?}", event.user_id, event.factor);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct ChallengePassed {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
    pub factor: Factor,
}

/// A user gave a wrong code or passkey to the second step.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::ChallengeFailed;
///
/// #[listener]
/// pub async fn audit(event: Event<ChallengeFailed>) -> laravel::Result<()> {
///     println!("user {} gave a wrong code", event.user_id);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct ChallengeFailed {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
}

/// A user's browser was remembered, so it skips the challenge for `MFA_REMEMBER_DAYS`.
///
/// ```no_run
/// use laravel::event::{Event, listener};
/// use laravel_mfa::DeviceRemembered;
///
/// #[listener]
/// pub async fn audit(event: Event<DeviceRemembered>) -> laravel::Result<()> {
///     println!("user {} remembered device {}", event.user_id, event.device_id);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct DeviceRemembered {
    /// The user's model, by its morph name, such as `user`.
    pub user_type: &'static str,
    pub user_id: i64,
    pub device_id: i64,
}
