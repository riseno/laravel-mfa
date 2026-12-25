//! The second step: its state, in the session so every server reads it, and its attempts, in the
//! cache so they're counted across servers.

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::auth::Auth;
use laravel::context::Context;
use laravel::http::Request;
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use laravel_http::session::SessionInternals as _;
use serde::{Deserialize, Serialize};

use crate::factors::{self, recovery};
use crate::models::user::Owner;
use crate::policy;
use crate::service_provider::Settings;
use crate::{ChallengeFailed, ChallengePassed, Error, Factor, HasMfa, Mfa, MfaConfig, MfaFactor};

/// The session key of [`Passed`].
pub(crate) const PASSED: &str = "mfa.passed";

/// Who passed the second step in a session, and when.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Passed {
    pub(crate) user_type: String,
    pub(crate) user_id: i64,
    /// When they passed the challenge, in Unix seconds.
    pub(crate) at: i64,
}

/// The request's session, outside a handler's arguments.
pub(crate) fn session() -> Option<Session> {
    Context::current().and_then(|context| Session::of(&context))
}

/// How `owner` passed the second step in `session`, if they did.
pub(crate) fn passed(session: &Session, owner: Owner) -> Option<Passed> {
    session
        .get::<Passed>(PASSED)
        .filter(|passed| passed.user_type == owner.user_type && passed.user_id == owner.user_id)
}

/// Note in `session` that `owner` passed the challenge now, under a new session ID.
pub(crate) fn mark_passed(session: &Session, owner: Owner) -> laravel::Result<()> {
    session.regenerate()?;
    session.put(
        PASSED,
        Passed {
            user_type: owner.user_type.to_owned(),
            user_id: owner.user_id,
            at: laravel::now().timestamp().as_second(),
        },
    );
    Ok(())
}

/// The keys `owner`'s attempts are counted under: the minute's and the day's.
fn attempts_keys(owner: Owner) -> [String; 2] {
    let Owner { user_type, user_id } = owner;
    [
        format!("mfa:attempts:{user_type}:{user_id}"),
        format!("mfa:attempts:day:{user_type}:{user_id}"),
    ]
}

/// Count a code `owner` gave, refusing it past `MFA_MAX_ATTEMPTS` this minute or
/// `MFA_MAX_DAILY_ATTEMPTS` today.
pub(crate) async fn attempt(owner: Owner) -> laravel::Result<()> {
    let config = MfaConfig::current();
    let max = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
    let [minute, day] = attempts_keys(owner);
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

/// Forget `owner`'s attempts, once a code was right.
pub(crate) async fn clear(owner: Owner) -> laravel::Result<()> {
    for key in attempts_keys(owner) {
        rate_limit::clear(&key).await?;
    }
    Ok(())
}

impl Mfa {
    /// Whether the signed-in user of `request` passed the second step: in this session, or on a
    /// device they remembered. `false` for a guest, and for a user who passed no challenge, so
    /// for one with no factor: to let those through, as `RequireMfa` does, ask
    /// `user.mfa().enabled()` first.
    ///
    /// ```no_run
    /// use laravel::http::Request;
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(request: Request, user: U) -> laravel::Result<()> {
    /// if user.mfa().enabled().await? && !Mfa::passed(&request).await? {
    ///     // refuse, or send them to the challenge
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn passed(request: &Request) -> laravel::Result<bool> {
        let settings = laravel::resolve::<Settings>().await?;
        let Some(user) = (settings.users)(request).await? else {
            return Ok(false);
        };
        let session = request.session().ok();
        if session.is_some_and(|session| passed(session, user.owner).is_some()) {
            return Ok(true);
        }
        Ok(policy::devices::recognizes(request, user.owner)
            .await?
            .is_some())
    }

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
        let owner = user.mfa().owner();
        let Owner { user_type, user_id } = owner;
        attempt(owner).await?;
        let confirmed = MfaFactor::confirmed(owner).get().await?;
        if confirmed.is_empty() {
            return Err(Error::NotEnabled.into());
        }
        let Some(factor) = check(owner, &confirmed, self.code).await? else {
            ChallengeFailed { user_type, user_id }.dispatch().await?;
            return Err(factors::refusal(owner, &confirmed, self.code).await?);
        };
        clear(owner).await?;
        mark_passed(&session, owner)?;
        ChallengePassed {
            user_type,
            user_id,
            factor,
        }
        .dispatch()
        .await?;
        if self.remember_device {
            policy::devices::remember(&session, owner).await?;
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
    owner: Owner,
    confirmed: &[MfaFactor],
    code: &str,
) -> laravel::Result<Option<Factor>> {
    if code.contains('-') {
        return Ok(recovery::verify(owner, code)
            .await?
            .then_some(Factor::RecoveryCode));
    }
    for factor in confirmed {
        if factors::verify(owner, factor, code).await? {
            return Ok(Some(factor.factor));
        }
    }
    Ok(None)
}
