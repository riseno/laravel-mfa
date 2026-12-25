use laravel::cookie::Cookie;
use laravel::http::{Middleware, Next, Request, Response};

use super::challenge;
use crate::models::user::Owner;
use crate::service_provider::Settings;
use crate::{Error, MfaConfig, MfaFactor, policy};

/// Middleware that lets a signed-in user through once they passed the second step in this
/// session, or are on a remembered device. A user with a confirmed factor otherwise goes to the
/// challenge page, and one who must enroll to the setup page. A request that expects JSON gets
/// `403` with `challenge_required` or `enrollment_required`. Put it after `Authenticate`: a
/// guest gets `401`.
///
/// ```no_run
/// # use laravel::routing::Router;
/// # async fn show() {}
/// use laravel::auth::Authenticate;
/// use laravel_mfa::RequireMfa;
///
/// # fn routes(route: &mut Router) {
/// route.get("/dashboard", show).middleware(Authenticate).middleware(RequireMfa);
/// # }
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct RequireMfa;

impl RequireMfa {
    /// Middleware that lets a user through once they passed the challenge within
    /// `MFA_STEP_UP_MINUTES`, as Laravel's `password.confirm`, and sends them to the challenge
    /// page again otherwise. A remembered device doesn't count, and a user with no factor goes to
    /// the setup page.
    ///
    /// ```no_run
    /// # use laravel::routing::Router;
    /// # async fn destroy() {}
    /// use laravel::auth::Authenticate;
    /// use laravel_mfa::RequireMfa;
    ///
    /// # fn routes(route: &mut Router) {
    /// route.delete("/account", destroy).middleware(Authenticate).middleware(RequireMfa::step_up());
    /// # }
    /// ```
    #[must_use]
    pub fn step_up() -> RequireStepUp {
        RequireStepUp
    }

    /// Middleware for the pages that change a user's factors: setting one up, confirming it,
    /// adding a passkey, new recovery codes, turning a factor off. A user with a confirmed factor
    /// passes the challenge within `MFA_STEP_UP_MINUTES` first, so a stolen password can't add
    /// a factor of its own or remove theirs; a user with none goes through to enroll their first,
    /// even one `RequireMfa` sends here.
    ///
    /// ```no_run
    /// # use laravel::routing::Router;
    /// # async fn show() {}
    /// # async fn enable() {}
    /// use laravel::auth::Authenticate;
    /// use laravel_mfa::RequireMfa;
    ///
    /// # fn routes(route: &mut Router) {
    /// route.middleware((Authenticate, RequireMfa::setup())).group(|route| {
    ///     route.get("/settings/two-factor", show);
    ///     route.post("/settings/two-factor/totp", enable);
    /// });
    /// # }
    /// ```
    #[must_use]
    pub fn setup() -> ProtectSetup {
        ProtectSetup
    }
}

/// The middleware [`RequireMfa::step_up`] returns.
///
/// ```no_run
/// let middleware: laravel_mfa::RequireStepUp = laravel_mfa::RequireMfa::step_up();
/// ```
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct RequireStepUp;

/// The middleware [`RequireMfa::setup`] returns.
///
/// ```no_run
/// let middleware: laravel_mfa::ProtectSetup = laravel_mfa::RequireMfa::setup();
/// ```
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ProtectSetup;

/// What a request behind each middleware needs.
#[derive(Clone, Copy, PartialEq)]
enum Need {
    Pass,
    StepUp,
    Setup,
}

impl Middleware for RequireMfa {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        guard(request, next, Need::Pass).await
    }
}

impl Middleware for RequireStepUp {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        guard(request, next, Need::StepUp).await
    }
}

impl Middleware for ProtectSetup {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        guard(request, next, Need::Setup).await
    }
}

/// `request`'s response once [`gate`] lets it through, with the cookie of a device the challenge
/// just remembered, or of a remembered one that's due again.
async fn guard(request: Request, next: Next, need: Need) -> laravel::Result<Response> {
    let (owner, again) = gate(&request, need).await?;
    let device = policy::devices::store(&request, owner).await?.or(again);
    let response = next.run(request).await;
    Ok(match device {
        Some(cookie) => response.with_cookie(cookie),
        None => response,
    })
}

/// The user, and the device cookie to send again, when `request` may go on, or the refusal the provider's renderer turns into a
/// redirect, or a `403` for JSON.
async fn gate(request: &Request, need: Need) -> laravel::Result<(Owner, Option<Cookie>)> {
    let settings = laravel::resolve::<Settings>().await?;
    let Some(user) = (settings.users)(request).await? else {
        return Err(laravel_http::auth::unauthenticated());
    };
    let passed = challenge::passed(request.session()?, user.owner);
    if need == Need::Pass {
        if passed.is_some() {
            return Ok((user.owner, None));
        }
    } else {
        let window = MfaConfig::current().step_up_minutes * 60;
        let now = laravel::now().timestamp().as_second();
        if passed.is_some_and(|passed| now - passed.at <= window) {
            return Ok((user.owner, None));
        }
    }
    let enabled = MfaFactor::confirmed(user.owner).exists().await?;
    match (need, enabled) {
        (Need::StepUp | Need::Setup, true) => Err(Error::StepUpRequired.into()),
        (Need::StepUp, false) => Err(Error::EnrollmentRequired.into()),
        (Need::Setup, false) => Ok((user.owner, None)),
        (Need::Pass, true) => {
            let Some(again) = policy::devices::recognizes(request, user.owner).await? else {
                return Err(Error::ChallengeRequired.into());
            };
            Ok((user.owner, again))
        }
        (Need::Pass, false) => {
            if policy::must_enroll(&settings.requirement, &user).await? {
                return Err(Error::EnrollmentRequired.into());
            }
            Ok((user.owner, None))
        }
    }
}
