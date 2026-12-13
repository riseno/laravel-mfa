//! The second step: its state, in the session so every server reads it, and its attempts, in the
//! cache so they're counted across servers.

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::auth::Auth;
use laravel::context::Context;
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use laravel_http::session::SessionInternals as _;
use serde::{Deserialize, Serialize};

use crate::factors::{self, recovery};
use crate::{ChallengeFailed, ChallengePassed, Error, Factor, HasMfa, Mfa, MfaConfig, MfaFactor};

/// The session key of [`Passed`].
pub(crate) const PASSED: &str = "mfa.passed";

/// Who passed the second step in a session, and when.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Passed {
    pub(crate) user_id: i64,
    /// When they passed the challenge, in Unix seconds.
    pub(crate) at: i64,
}

/// The request's session, outside a handler's arguments.
pub(crate) fn session() -> Option<Session> {
    Context::current().and_then(|context| Session::of(&context))
}

/// How `user_id` passed the second step in `session`, if they did.
pub(crate) fn passed(session: &Session, user_id: i64) -> Option<Passed> {
    session
        .get::<Passed>(PASSED)
        .filter(|passed| passed.user_id == user_id)
}

/// Note in `session` that `user_id` passed the challenge now, under a new session ID.
pub(crate) fn mark_passed(session: &Session, user_id: i64) -> laravel::Result<()> {
    session.regenerate()?;
    session.put(
        PASSED,
        Passed {
            user_id,
            at: laravel::now().timestamp().as_second(),
        },
    );
    Ok(())
}

/// The keys `user_id`'s attempts are counted under: the minute's and the day's.
fn attempts_keys(user_id: i64) -> [String; 2] {
    [
        format!("mfa:attempts:{user_id}"),
        format!("mfa:attempts:day:{user_id}"),
    ]
}

/// Count a code `user_id` gave, refusing it past `MFA_MAX_ATTEMPTS` this minute or
/// `MFA_MAX_DAILY_ATTEMPTS` today.
pub(crate) async fn attempt(user_id: i64) -> laravel::Result<()> {
    let config = MfaConfig::current();
    let max = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
    let [minute, day] = attempts_keys(user_id);
    // The minute's limit first, so a code it refuses doesn't spend one of the day's.
    for (key, limit) in [
        (minute, Limit::per_minute(max(config.max_attempts))),
        (day, Limit::per_day(max(config.max_daily_attempts))),
    ] {
        if let Err(refused) = rate_limit::attempt(&key, limit).await? {
            return Err(Error::TooManyAttempts {
                retry_after: refused.retry_after().as_secs(),
            }
            .into());
        }
    }
    Ok(())
}

/// Forget `user_id`'s attempts, once a code was right.
pub(crate) async fn clear(user_id: i64) -> laravel::Result<()> {
    for key in attempts_keys(user_id) {
        rate_limit::clear(&key).await?;
    }
    Ok(())
}

impl Mfa {
    /// Check the second step's `code` for the signed-in user: a TOTP code, an email code or a
    /// recovery code, whichever it is. Passing it lets them through `RequireMfa`.
    ///
    /// It fails with `401` for a guest, `NotEnabled` for a user with no factor, `InvalidCode`
    /// when the code is wrong, and `TooManyAttempts` after `MFA_MAX_ATTEMPTS` wrong codes in a
    /// minute or `MFA_MAX_DAILY_ATTEMPTS` in a day.
    ///
    /// ```no_run
    /// use laravel::auth::Auth;
    /// use laravel::http::Redirect;
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(auth: Auth<U>, code: &str, remember: bool) -> laravel::Result<Redirect> {
    /// let challenge = Mfa::challenge(&auth, code);
    /// if remember {
    ///     challenge.remember_device().await?;
    /// } else {
    ///     challenge.await?;
    /// }
    /// Ok(Redirect::to("/dashboard"))
    /// # }
    /// ```
    pub fn challenge<'a, U: HasMfa>(auth: &'a Auth<U>, code: &'a str) -> PendingChallenge<'a, U> {
        PendingChallenge {
            auth,
            code,
            remember_device: false,
        }
    }
}

/// [`Mfa::challenge`], until it's awaited. It awaits to the [`Factor`] the code was for.
///
/// ```no_run
/// use laravel::auth::Auth;
/// use laravel_mfa::prelude::*;
///
/// # async fn example<U: HasMfa>(auth: Auth<U>) -> laravel::Result<()> {
/// let factor = Mfa::challenge(&auth, "123456").remember_device().await?;
/// # Ok(()) }
/// ```
#[must_use = "the challenge checks nothing until it's awaited"]
pub struct PendingChallenge<'a, U: HasMfa> {
    auth: &'a Auth<U>,
    code: &'a str,
    remember_device: bool,
}

impl<U: HasMfa> PendingChallenge<'_, U> {
    /// Also remember this browser, so it skips the challenge for `MFA_REMEMBER_DAYS`.
    ///
    /// ```no_run
    /// use laravel::auth::Auth;
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(auth: Auth<U>) -> laravel::Result<()> {
    /// Mfa::challenge(&auth, "123456").remember_device().await?;
    /// # Ok(()) }
    /// ```
    pub fn remember_device(mut self) -> Self {
        self.remember_device = true;
        self
    }

    async fn run(self) -> laravel::Result<Factor> {
        let Some(user) = self.auth.user().await? else {
            return Err(laravel_http::auth::unauthenticated());
        };
        let session = session().ok_or_else(|| {
            laravel::Error::msg(
                "Mfa::challenge needs a session: use it in routes of the `web` group, which start one",
            )
        })?;
        let user_id = user.mfa().id();
        attempt(user_id).await?;
        let confirmed = MfaFactor::confirmed(user_id).get().await?;
        if confirmed.is_empty() {
            return Err(Error::NotEnabled.into());
        }
        let Some(factor) = check(user_id, &confirmed, self.code).await? else {
            ChallengeFailed { user_id }.dispatch().await?;
            return Err(factors::refusal(&confirmed, self.code).await?);
        };
        clear(user_id).await?;
        mark_passed(&session, user_id)?;
        ChallengePassed { user_id, factor }.dispatch().await?;
        if self.remember_device {
            crate::policy::devices::remember(&session, user_id).await?;
        }
        Ok(factor)
    }
}

impl<'a, U: HasMfa> IntoFuture for PendingChallenge<'a, U> {
    type Output = laravel::Result<Factor>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// The factor `code` passes for, spent: a recovery code has a dash, any other code is tried
/// against each confirmed factor.
async fn check(
    user_id: i64,
    confirmed: &[MfaFactor],
    code: &str,
) -> laravel::Result<Option<Factor>> {
    if code.contains('-') {
        return Ok(recovery::verify(user_id, code)
            .await?
            .then_some(Factor::RecoveryCode));
    }
    for factor in confirmed {
        if factors::verify(factor, code).await? {
            return Ok(Some(factor.factor));
        }
    }
    Ok(None)
}
