use laravel::auth::Authenticatable;
use laravel::db::{self, col, values};
use laravel::model::Model;
use serde::Serialize;
use serde_json::Value;

use crate::http::challenge;
use crate::{Error, Factor, FactorDisabled, FactorEnabled, MfaFactor, factors};

/// The key of a user model: the `u64` that `laravel new` generates, or an `i64`. The package's
/// tables keep it as an `i64`.
///
/// ```
/// use laravel_mfa::UserKey;
///
/// assert_eq!(42_u64.to_i64(), 42);
/// ```
pub trait UserKey: Copy + Send + Sync + 'static + private::Sealed {
    /// The key as the package's tables keep it.
    fn to_i64(self) -> i64;
}

impl UserKey for i64 {
    fn to_i64(self) -> i64 {
        self
    }
}

// A bijection, so a key past `i64::MAX`, which no database's sequence reaches, still names one
// user.
impl UserKey for u64 {
    fn to_i64(self) -> i64 {
        self.cast_signed()
    }
}

mod private {
    pub trait Sealed {}
    impl Sealed for i64 {}
    impl Sealed for u64 {}
}

/// A user who can have MFA, as Cashier's `Billable` is a user who can pay. Implement it with an
/// empty `impl`:
///
/// ```no_run
/// use laravel::auth::{Authenticatable, RememberToken};
/// use laravel::hash::PasswordHash;
/// use laravel::model::model;
/// use laravel_mfa::prelude::*;
///
/// #[model]
/// #[derive(Authenticatable)]
/// pub struct User {
///     pub id: u64,
///     pub email: String,
///     #[serde(skip)]
///     pub password: PasswordHash,
///     #[serde(skip)]
///     pub remember_token: Option<RememberToken>,
/// }
///
/// impl HasMfa for User {}
///
/// # async fn example(user: User) -> laravel::Result<()> {
/// if !user.mfa().enabled().await? {
///     // send them to the setup page
/// }
/// # Ok(()) }
/// ```
///
/// The package's rows are keyed by the model's morph name, such as `user`, and the user's key, so
/// two user models in one database share nothing. Renaming the struct renames the morph and
/// leaves its rows behind: give it the old name with `#[model(morph = "..")]`.
///
/// Email codes go to its `email` column, and `Requirement::Roles` reads its `role` column, a
/// string or an array of them. Override [`mfa_email`](Self::mfa_email) or
/// [`mfa_roles`](Self::mfa_roles) when the model keeps them elsewhere, or skips them in its JSON.
pub trait HasMfa: Model<Key: UserKey> + Authenticatable + Serialize {
    /// The user's factors, recovery codes, passkeys and remembered devices.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// let factors = user.mfa().factors().await?;
    /// # Ok(()) }
    /// ```
    fn mfa(&self) -> UserMfa<'_, Self> {
        UserMfa { user: self }
    }

    /// Where email codes go: the model's `email`, unless it's overridden.
    ///
    /// ```no_run
    /// use laravel_mfa::HasMfa;
    /// # use laravel::auth::{Authenticatable, RememberToken};
    /// # use laravel::hash::PasswordHash;
    /// # #[laravel::model::model]
    /// # #[derive(Authenticatable)]
    /// # pub struct User { pub id: u64, pub work_email: String, #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
    ///
    /// impl HasMfa for User {
    ///     fn mfa_email(&self) -> Option<String> {
    ///         Some(self.work_email.clone())
    ///     }
    /// }
    /// ```
    fn mfa_email(&self) -> Option<String> {
        match column(self, "email") {
            Some(Value::String(email)) => Some(email),
            _ => None,
        }
    }

    /// The roles `Requirement::Roles` checks: the model's `role`, a string or an array of them,
    /// unless it's overridden.
    ///
    /// ```no_run
    /// use laravel_mfa::HasMfa;
    /// # use laravel::auth::{Authenticatable, RememberToken};
    /// # use laravel::hash::PasswordHash;
    /// # #[laravel::model::model]
    /// # #[derive(Authenticatable)]
    /// # pub struct User { pub id: u64, pub is_admin: bool, #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
    ///
    /// impl HasMfa for User {
    ///     fn mfa_roles(&self) -> Vec<String> {
    ///         if self.is_admin { vec!["admin".to_owned()] } else { Vec::new() }
    ///     }
    /// }
    /// ```
    fn mfa_roles(&self) -> Vec<String> {
        match column(self, "role") {
            Some(Value::String(role)) => vec![role],
            Some(Value::Array(roles)) => roles
                .into_iter()
                .filter_map(|role| match role {
                    Value::String(role) => Some(role),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// `user`'s field `name`, as the model's JSON has it.
fn column(user: &impl Serialize, name: &str) -> Option<Value> {
    match serde_json::to_value(user) {
        Ok(Value::Object(mut fields)) => fields.remove(name),
        _ => None,
    }
}

/// Whose a row is: the user model's morph name and the user's key, so two user types with one ID
/// share nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owner {
    pub(crate) user_type: &'static str,
    pub(crate) user_id: i64,
}

/// One user's MFA: what `user.mfa()` and `Mfa::for_(&user)` return.
///
/// ```no_run
/// use laravel_mfa::prelude::*;
///
/// # async fn example(user: impl HasMfa) -> laravel::Result<()> {
/// if user.mfa().factors().await?.contains(&Factor::Totp) {
///     user.mfa().disable(Factor::Totp).await?;
/// }
/// # Ok(()) }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct UserMfa<'a, U> {
    pub(crate) user: &'a U,
}

impl<U: HasMfa> UserMfa<'_, U> {
    /// Whose rows these are.
    pub(crate) fn owner(&self) -> Owner {
        Owner {
            user_type: U::META.morph,
            user_id: U::META.key.get(self.user).to_i64(),
        }
    }

    /// The user's rows of `mfa_factors`, pending and confirmed.
    pub(crate) fn rows(&self) -> db::Builder<MfaFactor> {
        MfaFactor::of(self.owner())
    }

    /// Whether the user has a confirmed factor, so `RequireMfa` challenges them. Recovery codes
    /// alone don't count.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// let protected = user.mfa().enabled().await?;
    /// # Ok(()) }
    /// ```
    pub async fn enabled(&self) -> laravel::Result<bool> {
        MfaFactor::confirmed(self.owner()).exists().await
    }

    /// The user's confirmed factors, the first confirmed first.
    ///
    /// ```no_run
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example(user: impl HasMfa) -> laravel::Result<()> {
    /// let has_totp = user.mfa().factors().await?.contains(&Factor::Totp);
    /// # Ok(()) }
    /// ```
    pub async fn factors(&self) -> laravel::Result<Vec<Factor>> {
        let rows = MfaFactor::confirmed(self.owner())
            .oldest(MfaFactor::confirmed_at)
            .get()
            .await?;
        Ok(rows.into_iter().map(|row| row.factor).collect())
    }

    /// Confirm the pending factor that `code` is right for, with the first code from it, and
    /// return which it was. The user's first factor counts as passing the challenge in this
    /// session, so they aren't asked for a code they just gave; another one doesn't, as it proves
    /// nothing about the factor they had.
    ///
    /// It fails with `NotEnabled` when nothing is pending, `InvalidCode` when the code is wrong,
    /// and `TooManyAttempts` after `MFA_MAX_ATTEMPTS` wrong codes in a minute or
    /// `MFA_MAX_DAILY_ATTEMPTS` in a day.
    ///
    /// ```no_run
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example(user: impl HasMfa) -> laravel::Result<()> {
    /// match user.mfa().confirm("123456").await {
    ///     Ok(factor) => println!("{factor:?} is on"),
    ///     Err(error) if error.is_invalid_code() => { /* show the QR code again */ }
    ///     Err(error) => return Err(error),
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn confirm(&self, code: &str) -> laravel::Result<Factor> {
        let owner = self.owner();
        let Owner { user_type, user_id } = owner;
        challenge::attempt(owner).await?;
        let pending = self
            .rows()
            .filter(MfaFactor::confirmed_at.is_null())
            .get()
            .await?;
        if pending.is_empty() {
            return Err(Error::NotEnabled.into());
        }
        // A new factor proves its own code, not the one the user had: only the first passes.
        let first = !MfaFactor::confirmed(owner).exists().await?;
        for row in &pending {
            if !factors::verify(owner, row, code).await? {
                continue;
            }
            let now = laravel::now().timestamp();
            db::transaction(async |_| {
                // Of two servers confirming at once, one changes the row and tells the listeners.
                let confirmed = MfaFactor::query()
                    .filter(MfaFactor::id.eq(row.id) & MfaFactor::confirmed_at.is_null())
                    .update_values(
                        values! { confirmed_at: now, last_used_at: now, updated_at: now },
                    )
                    .await?;
                if confirmed == 1 {
                    FactorEnabled {
                        user_type,
                        user_id,
                        factor: row.factor,
                    }
                    .dispatch()
                    .await?;
                }
                Ok(())
            })
            .await?;
            challenge::clear(owner).await?;
            if let Some(session) = challenge::session().filter(|_| first) {
                challenge::mark_passed(&session, owner)?;
            }
            return Ok(row.factor);
        }
        Err(factors::refusal(owner, &pending, code).await?)
    }

    /// Turn `factor` off, and delete what it kept: the TOTP secret, the email code, the recovery
    /// codes or every passkey. The last factor off takes the recovery codes and remembered
    /// devices with it. Nothing changes, and nothing is dispatched, when it isn't on.
    ///
    /// ```no_run
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example(user: impl HasMfa) -> laravel::Result<()> {
    /// user.mfa().disable(Factor::Totp).await?;
    /// # Ok(()) }
    /// ```
    pub async fn disable(&self, factor: Factor) -> laravel::Result<()> {
        let Owner { user_type, user_id } = self.owner();
        let kept = match factor {
            Factor::Totp => None,
            Factor::RecoveryCode => Some("mfa_recovery_codes"),
            Factor::Email => Some("mfa_email_codes"),
            Factor::Passkey => Some("mfa_passkeys"),
        };
        db::transaction(async |_| {
            let mut deleted = self
                .rows()
                .filter(MfaFactor::factor.eq(factor))
                .delete()
                .await?;
            if let Some(table) = kept {
                deleted += db::table(table)
                    .filter(col("user_type").eq(user_type) & col("user_id").eq(user_id))
                    .delete()
                    .await?;
            }
            if deleted > 0 {
                self.forget_ways_around().await?;
                FactorDisabled {
                    user_type,
                    user_id,
                    factor,
                }
                .dispatch()
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// With no factor left on, delete the recovery codes and remembered devices, so they don't
    /// get around the next factor the user turns on.
    pub(crate) async fn forget_ways_around(&self) -> laravel::Result<()> {
        let Owner { user_type, user_id } = self.owner();
        if MfaFactor::confirmed(self.owner()).exists().await? {
            return Ok(());
        }
        for table in ["mfa_recovery_codes", "mfa_remembered_devices"] {
            db::table(table)
                .filter(col("user_type").eq(user_type) & col("user_id").eq(user_id))
                .delete()
                .await?;
        }
        Ok(())
    }
}
