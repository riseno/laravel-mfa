//! The factors: TOTP and recovery codes, email codes and passkeys, and what they share.

pub(crate) mod crypto;
pub(crate) mod email;
#[cfg(feature = "passkeys")]
pub(crate) mod passkeys;
pub(crate) mod recovery;
pub(crate) mod totp;

use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::models::user::Owner;
use crate::{Error, HasMfa, MfaFactor, UserMfa, testing};

/// A way through the second step. Stored as its name in snake case, such as `recovery_code`.
///
/// ```
/// use laravel_mfa::Factor;
///
/// assert_eq!(serde_json::to_value(Factor::RecoveryCode).unwrap(), "recovery_code");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Factor {
    /// A six-digit code from an authenticator app.
    Totp,
    /// One of the codes the user saved, each good once.
    RecoveryCode,
    /// A six-digit code mailed to the user.
    Email,
    /// A passkey: Touch ID, Windows Hello, a phone or a security key.
    Passkey,
}

/// The facade for the second step of the signed-in request: [`challenge`](Mfa::challenge) takes
/// its code.
///
/// ```no_run
/// use laravel::auth::Auth;
/// use laravel_mfa::prelude::*;
///
/// # async fn example<U: HasMfa>(auth: Auth<U>) -> laravel::Result<()> {
/// let factor = Mfa::challenge(&auth, "123456").await?;
/// # Ok(()) }
/// ```
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Mfa;

impl Mfa {
    /// `user`'s factors: the same as `user.mfa()`, for code that reads better from the facade.
    ///
    /// ```no_run
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example(user: impl HasMfa) -> laravel::Result<()> {
    /// if !Mfa::for_(&user).enabled().await? {
    ///     // offer to set it up
    /// }
    /// # Ok(()) }
    /// ```
    pub fn for_<U: HasMfa>(user: &U) -> UserMfa<'_, U> {
        user.mfa()
    }
}

/// Whether `code` is right for `factor`, spent if it is. A recovery code has no row in
/// `mfa_factors` and a passkey no code, so neither is checked here. Under `testing::fake()`,
/// `"000000"` is right for every factor.
pub(crate) async fn verify(owner: Owner, factor: &MfaFactor, code: &str) -> laravel::Result<bool> {
    if testing::accepts(code) {
        return Ok(true);
    }
    match factor.factor {
        Factor::Totp => totp::verify(owner, factor, code).await,
        Factor::Email => email::verify(owner, code).await,
        Factor::RecoveryCode | Factor::Passkey => Ok(false),
    }
}

/// Why `code` passed none of `rows`: [`Error::ExpiredCode`] when one is the email row and `code`
/// its expired code, or else [`Error::InvalidCode`].
pub(crate) async fn refusal(
    owner: Owner,
    rows: &[MfaFactor],
    code: &str,
) -> laravel::Result<laravel::Error> {
    if rows.iter().any(|row| row.factor == Factor::Email) && email::expired(owner, code).await? {
        return Ok(Error::ExpiredCode.into());
    }
    Ok(Error::InvalidCode.into())
}
