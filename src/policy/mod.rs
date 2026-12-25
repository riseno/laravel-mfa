//! Who must have MFA, and from when.

pub(crate) mod devices;

use laravel::db::{self, values};

use crate::models::user::Owner;
use crate::{MfaConfig, MfaRequirement};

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

    /// The organization whose rule applies to `user` in this request, `0` for a rule outside
    /// organizations, or `None` when it doesn't apply.
    fn applies(&self, user: &MfaUser) -> laravel::Result<Option<i64>> {
        Ok(match self {
            Self::None => None,
            Self::Everyone => Some(0),
            Self::Roles(roles) => user
                .roles
                .iter()
                .any(|role| roles.contains(role))
                .then_some(0),
            #[cfg(feature = "organization")]
            Self::Organizations => {
                use laravel_organization::{HasSettings as _, Organization};

                match Organization::current() {
                    Some(organization)
                        if organization.settings().get_or("mfa.required", false)? =>
                    {
                        Some(organization.id)
                    }
                    _ => None,
                }
            }
        })
    }
}

/// The signed-in user, as the middleware needs them, whatever the app's user model.
#[derive(Clone, Debug)]
pub(crate) struct MfaUser {
    pub(crate) owner: Owner,
    pub(crate) roles: Vec<String>,
}

/// Whether `user`, who has no factor, must enroll before going on: once the requirement has
/// applied to them for `MFA_GRACE_DAYS`.
pub(crate) async fn must_enroll(
    requirement: &Requirement,
    user: &MfaUser,
) -> laravel::Result<bool> {
    let Some(organization_id) = requirement.applies(user)? else {
        return Ok(false);
    };
    let Owner { user_type, user_id } = user.owner;
    let required_at = || {
        MfaRequirement::query()
            .filter(
                MfaRequirement::user_type.eq(user_type)
                    & MfaRequirement::user_id.eq(user_id)
                    & MfaRequirement::organization_id.eq(organization_id),
            )
            .value(MfaRequirement::required_at)
    };
    let now = laravel::now().timestamp();
    let required_at = match required_at().await? {
        Some(at) => at,
        None => {
            // Of the servers that see the user first, one inserts the row, and every one reads
            // its time, so the grace starts once.
            db::table("mfa_requirements")
                .insert_or_ignore(values! {
                    user_type: user_type,
                    user_id: user_id,
                    organization_id: organization_id,
                    required_at: now,
                    created_at: now,
                    updated_at: now,
                })
                .await?;
            required_at().await?.unwrap_or(now)
        }
    };
    let grace = MfaConfig::current().grace_days * 86_400;
    Ok(now.as_second() >= required_at.as_second() + grace)
}
