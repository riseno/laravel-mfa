use laravel::http::{Middleware, Next, Request, Response};

use super::challenge;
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
}

/// The middleware [`RequireMfa::step_up`] returns.
///
/// ```no_run
/// let middleware: laravel_mfa::RequireStepUp = laravel_mfa::RequireMfa::step_up();
/// ```
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct RequireStepUp;

impl Middleware for RequireMfa {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        guard(request, next, false).await
    }
}

impl Middleware for RequireStepUp {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        guard(request, next, true).await
    }
}

/// `request`'s response once [`gate`] lets it through, with the cookie of a device the challenge
/// just remembered.
async fn guard(request: Request, next: Next, step_up: bool) -> laravel::Result<Response> {
    let user_id = gate(&request, step_up).await?;
    let device = policy::devices::store(&request, user_id).await?;
    let response = next.run(request).await;
    Ok(match device {
        Some(cookie) => response.with_cookie(cookie),
        None => response,
    })
}

/// The user's key when `request` may go on, or the refusal the provider's renderer turns into a
/// redirect, or a `403` for JSON.
async fn gate(request: &Request, step_up: bool) -> laravel::Result<i64> {
    let settings = laravel::resolve::<Settings>().await?;
    let Some(user) = (settings.users)(request).await? else {
        return Err(laravel_http::auth::unauthenticated());
    };
    let passed = challenge::passed(request.session()?, user.id);
    if step_up {
        let window = MfaConfig::current().step_up_minutes * 60;
        let now = laravel::now().timestamp().as_second();
        if passed
            .and_then(|passed| passed.at)
            .is_some_and(|at| now - at <= window)
        {
            return Ok(user.id);
        }
    } else if passed.is_some() {
        return Ok(user.id);
    }
    let enabled = MfaFactor::confirmed(user.id).exists().await?;
    if step_up {
        return Err(if enabled {
            Error::StepUpRequired
        } else {
            Error::EnrollmentRequired
        }
        .into());
    }
    if enabled {
        if !policy::devices::recognizes(request, user.id).await? {
            return Err(Error::ChallengeRequired.into());
        }
        return Ok(user.id);
    }
    if policy::must_enroll(&settings.requirement, &user).await? {
        return Err(Error::EnrollmentRequired.into());
    }
    Ok(user.id)
}
