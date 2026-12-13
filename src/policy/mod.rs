//! Who must have MFA, and from when.

pub(crate) mod devices;

/// Who must have MFA: `RequireMfa` sends a user it applies to, who has no factor, to the setup
/// page. Nobody, unless it's set.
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
///     providers.add(MfaServiceProvider::<User>::new().require(Requirement::Everyone));
/// });
/// # let _ = app;
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    /// Nobody must have MFA; those who enable it are challenged.
    #[default]
    None,
    /// Every user.
    Everyone,
    /// Users with one of these roles, from [`HasMfa::mfa_roles`](crate::HasMfa::mfa_roles).
    Roles(Vec<String>),
    /// Members of an organization whose setting `mfa.required` is `true`, in requests where it's
    /// the current organization.
    #[cfg(feature = "organization")]
    Organizations,
}

impl Requirement {
    /// Users with one of `roles`.
    ///
    /// ```
    /// use laravel_mfa::Requirement;
    ///
    /// assert_eq!(
    ///     Requirement::roles(["admin"]),
    ///     Requirement::Roles(vec!["admin".to_owned()])
    /// );
    /// ```
    pub fn roles<I, S>(roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Roles(roles.into_iter().map(Into::into).collect())
    }

    /// Whether it applies to `user` in this request.
    fn applies(&self, user: &MfaUser) -> laravel::Result<bool> {
        Ok(match self {
            Self::None => false,
            Self::Everyone => true,
            Self::Roles(roles) => user.roles.iter().any(|role| roles.contains(role)),
            #[cfg(feature = "organization")]
            Self::Organizations => {
                use laravel_organization::{HasSettings as _, Organization};

                match Organization::current() {
                    Some(organization) => organization.settings().get_or("mfa.required", false)?,
                    None => false,
                }
            }
        })
    }
}

/// The signed-in user, as the middleware needs them, whatever the app's user model.
#[derive(Clone, Debug)]
pub(crate) struct MfaUser {
    pub(crate) id: i64,
    pub(crate) roles: Vec<String>,
}

/// Whether `user`, who has no factor, must enroll before going on.
pub(crate) async fn must_enroll(
    requirement: &Requirement,
    user: &MfaUser,
) -> laravel::Result<bool> {
    // ponytail: no grace yet, so the requirement holds from the first request; step 4 starts
    // MFA_GRACE_DAYS in `mfa_requirements`.
    requirement.applies(user)
}
