use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;

use laravel::config::cache::StoreConfig;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::{IntoResponse, Json, Redirect, Request};

use crate::policy::MfaUser;
use crate::{Error, HasMfa, MfaConfig, Requirement, notifications, testing};

laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");

/// The signed-in user of a request, whatever the app's user model: what lets the middleware,
/// which isn't generic, read the `U` of `MfaServiceProvider<U>`.
type Users =
    for<'r> fn(
        &'r Request,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<MfaUser>>> + Send + 'r>>;

fn users<U: HasMfa>(
    request: &Request,
) -> Pin<Box<dyn Future<Output = laravel::Result<Option<MfaUser>>> + Send + '_>> {
    Box::pin(async move {
        Ok(request.user::<U>().await?.map(|user| MfaUser {
            owner: user.mfa().owner(),
            roles: user.mfa_roles(),
        }))
    })
}

/// What the provider was given, as `RequireMfa` reads it: a container instance.
pub(crate) struct Settings {
    pub(crate) users: Users,
    pub(crate) requirement: Requirement,
    /// `U`'s morph name, table and key column.
    pub(crate) user_type: &'static str,
    pub(crate) table: &'static str,
    pub(crate) key: &'static str,
}

/// Registers MFA for the user model `U`: the `mfa_*` migrations, who must have it, and the pages
/// `RequireMfa` sends a user to. A browser that a refusal stops goes to the page that gets it
/// through, and a request that expects JSON gets the refusal. Booting fails, with an error that
/// names what to fix, for settings out of range, for pages that aren't paths, and in production
/// for the `memory` cache store. It schedules `mfa:prune` daily.
///
/// ```no_run
/// use laravel::Application;
/// use laravel_mfa::prelude::*;
/// # #[laravel::model::model]
/// # #[derive(laravel::auth::Authenticatable)]
/// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
/// # impl HasMfa for User {}
///
/// let app = Application::configure().with_providers(|providers| {
///     providers.add(
///         MfaServiceProvider::<User>::new()
///             .require(Requirement::roles(["admin"]))
///             .challenge_page("/two-factor-challenge")
///             .setup_page("/settings/two-factor"),
///     );
/// });
/// # let _ = app;
/// ```
pub struct MfaServiceProvider<U> {
    requirement: Requirement,
    challenge_page: String,
    setup_page: String,
    notify: bool,
    user: PhantomData<fn() -> U>,
}

impl<U> Clone for MfaServiceProvider<U> {
    fn clone(&self) -> Self {
        Self {
            requirement: self.requirement.clone(),
            challenge_page: self.challenge_page.clone(),
            setup_page: self.setup_page.clone(),
            notify: self.notify,
            user: PhantomData,
        }
    }
}

impl<U> fmt::Debug for MfaServiceProvider<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaServiceProvider")
            .field("requirement", &self.requirement)
            .field("challenge_page", &self.challenge_page)
            .field("setup_page", &self.setup_page)
            .field("notify", &self.notify)
            .finish_non_exhaustive()
    }
}

impl<U: HasMfa> Default for MfaServiceProvider<U> {
    fn default() -> Self {
        Self {
            requirement: Requirement::None,
            challenge_page: "/two-factor-challenge".to_owned(),
            setup_page: "/settings/two-factor".to_owned(),
            notify: false,
            user: PhantomData,
        }
    }
}

impl<U: HasMfa> MfaServiceProvider<U> {
    /// The provider: nobody must have MFA, the challenge page is `/two-factor-challenge` and the
    /// setup page `/settings/two-factor`.
    ///
    /// ```no_run
    /// # #[laravel::model::model]
    /// # #[derive(laravel::auth::Authenticatable)]
    /// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
    /// # impl laravel_mfa::HasMfa for User {}
    /// let provider = laravel_mfa::MfaServiceProvider::<User>::new();
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Who must have MFA.
    ///
    /// ```no_run
    /// use laravel_mfa::prelude::*;
    /// # #[laravel::model::model]
    /// # #[derive(laravel::auth::Authenticatable)]
    /// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
    /// # impl HasMfa for User {}
    ///
    /// let provider = MfaServiceProvider::<User>::new().require(Requirement::Everyone);
    /// ```
    #[must_use]
    pub fn require(mut self, requirement: Requirement) -> Self {
        self.requirement = requirement;
        self
    }

    /// Where `RequireMfa` sends a user to pass the challenge: the page with the code form, which
    /// posts to a handler that calls `Mfa::challenge`.
    ///
    /// ```no_run
    /// # #[laravel::model::model]
    /// # #[derive(laravel::auth::Authenticatable)]
    /// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
    /// # impl laravel_mfa::HasMfa for User {}
    /// let provider = laravel_mfa::MfaServiceProvider::<User>::new().challenge_page("/mfa");
    /// ```
    #[must_use]
    pub fn challenge_page(mut self, path: impl Into<String>) -> Self {
        self.challenge_page = path.into();
        self
    }

    /// Where `RequireMfa` sends a user who must enroll: the page that enables a factor.
    ///
    /// ```no_run
    /// # #[laravel::model::model]
    /// # #[derive(laravel::auth::Authenticatable)]
    /// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
    /// # impl laravel_mfa::HasMfa for User {}
    /// let provider = laravel_mfa::MfaServiceProvider::<User>::new().setup_page("/account/security");
    /// ```
    #[must_use]
    pub fn setup_page(mut self, path: impl Into<String>) -> Self {
        self.setup_page = path.into();
        self
    }

    /// Mail the user when a factor is turned on, with [`FactorEnabledMail`](crate::FactorEnabledMail),
    /// and when one of their recovery codes is used, with
    /// [`RecoveryCodeUsedMail`](crate::RecoveryCodeUsedMail), at `mfa_email()`. The mails go in the
    /// background once the change commits, and a failure to send is reported, not returned.
    ///
    /// ```no_run
    /// # #[laravel::model::model]
    /// # #[derive(laravel::auth::Authenticatable)]
    /// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
    /// # impl laravel_mfa::HasMfa for User {}
    /// let provider = laravel_mfa::MfaServiceProvider::<User>::new().notify();
    /// ```
    #[must_use]
    pub fn notify(mut self) -> Self {
        self.notify = true;
        self
    }

    /// The error that names the page that isn't a path, if any.
    fn check(&self) -> Result<(), Error> {
        for (setting, page) in [
            ("MfaServiceProvider::challenge_page", &self.challenge_page),
            ("MfaServiceProvider::setup_page", &self.setup_page),
        ] {
            // A browser reads `\` as `/`, so `/\evil.test` is another site too.
            if !page.starts_with('/') || page.starts_with("//") || page.contains('\\') {
                return Err(Error::config(
                    setting,
                    format!(
                        "is {page:?}: give a path on this site, such as \"/two-factor-challenge\""
                    ),
                ));
            }
        }
        Ok(())
    }
}

impl<U: HasMfa> ServiceProvider for MfaServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.views()
            .namespace("mfa", laravel::embed!("resources/views"));
        app.instance(Settings {
            users: users::<U>,
            requirement: self.requirement.clone(),
            user_type: U::META.morph,
            table: U::META.table,
            key: U::META.key.name(),
        });
        app.instance(testing::Fakes::default());
        app.events().listen(testing::passed);
        if self.notify {
            app.events()
                .listen(notifications::factor_enabled::<U>)
                .listen(notifications::recovery_code_used::<U>);
        }
        let (challenge_page, setup_page) = (self.challenge_page.clone(), self.setup_page.clone());
        // A browser goes to the page that gets it through, with a `GET`'s page kept for
        // `Redirect::intended`. A JSON client is told what the refusal is in plain words, and the
        // developer's message, which names the calls to make, goes to the log.
        app.errors()
            .render(move |refusal: &Error, request, status| {
                if status.is_server_error() {
                    return None;
                }
                tracing::debug!(error = refusal.code(), "{refusal}");
                if request.expects_json() {
                    return Some((status, Json(refusal.body())).into_response());
                }
                let page = match refusal {
                    Error::ChallengeRequired | Error::StepUpRequired => &challenge_page,
                    Error::EnrollmentRequired => &setup_page,
                    _ => return None,
                };
                if request.method() == "GET"
                    && let Ok(session) = request.session()
                {
                    session.put("url.intended", request.full_url());
                }
                Some(Redirect::to(page.clone()).into_response())
            });
        crate::console::register(app);
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config().section::<MfaConfig>().check()?;
        self.check()?;
        shared_cache(app.config())?;
        #[cfg(feature = "passkeys")]
        crate::factors::passkeys::relying_party(app.config().section(), app.config())?;
        Ok(())
    }
}

/// The error for the `memory` cache store in production: each server keeps one to itself, and
/// the attempt limits are in the cache, so they'd hold only per server.
fn shared_cache(config: &Config) -> Result<(), Error> {
    let store = &config.cache.default;
    if config.app.env.is_production()
        && matches!(config.cache.stores.get(store), Some(StoreConfig::Memory))
    {
        return Err(Error::config(
            "CACHE_STORE",
            format!(
                "is {store:?}, a store each server keeps to itself: give a store the servers share, such as \"redis\" or \"database\""
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[laravel::model::model]
    #[derive(laravel::auth::Authenticatable)]
    struct User {
        id: u64,
        #[serde(skip)]
        password: laravel::hash::PasswordHash,
        #[serde(skip)]
        remember_token: Option<laravel::auth::RememberToken>,
    }

    impl HasMfa for User {}

    #[test]
    fn boot_refuses_pages_that_arent_paths() {
        assert_eq!(MfaServiceProvider::<User>::new().check(), Ok(()));
        for page in [
            "two-factor",
            "https://evil.test/mfa",
            "//evil.test/mfa",
            "/\\evil.test/mfa",
        ] {
            let error = MfaServiceProvider::<User>::new()
                .setup_page(page)
                .check()
                .unwrap_err();
            assert!(
                error.to_string().contains("give a path on this site"),
                "{error}"
            );
        }
    }

    #[test]
    fn boot_refuses_the_memory_cache_store_in_production() {
        use laravel::config::app::Environment;

        let mut config = Config::default();
        assert_eq!(config.cache.default, "memory");
        for env in [Environment::Local, Environment::Testing] {
            config.app.env = env;
            assert_eq!(shared_cache(&config), Ok(()));
        }
        config.app.env = Environment::Production;
        let error = shared_cache(&config).unwrap_err().to_string();
        assert!(
            error.starts_with("CACHE_STORE is \"memory\"") && error.contains("\"redis\""),
            "{error}"
        );
        config.cache.default = "database".into();
        assert_eq!(shared_cache(&config), Ok(()));
    }
}
