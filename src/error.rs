use laravel::errors::Status;
use serde::Serialize;
use serde_json::{Value, json};

use crate::Factor;

/// Why a code, a passkey or a setting was refused, or why a request must pass the second step
/// first. Its `Display` is for the developer, and says what to do next in code;
/// [`message`](Self::message) is for the user, in plain words, and [`code`](Self::code) names it
/// for a client.
///
/// The package's async calls return a `laravel::Error` that carries it. Returned from a handler
/// with `?`, a refusal answers `403`, `409`, `422` or `429`, and a setting that's wrong `500`. A
/// request that expects JSON gets `{"message": .., "error": .., ..}`: the plain message, the code,
/// and the refusal's fields, such as `retry_after`, and the developer's message is logged at
/// `debug`. [`MfaError`] checks which it is, and [`Error::from_laravel`] gets it back to match on
/// its fields:
///
/// ```no_run
/// use laravel::auth::Auth;
/// use laravel_mfa::prelude::*;
///
/// # async fn example<U: HasMfa>(auth: Auth<U>, code: &str) -> laravel::Result<()> {
/// match Mfa::challenge(&auth, code).await {
///     Ok(factor) => { /* redirect to the page they asked for */ }
///     Err(error) if error.is_invalid_code() => { /* show the form again, with the message */ }
///     Err(error) => return Err(error),
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Error {
    /// The code is wrong, or was used already. It counts as an attempt.
    #[error(
        "The code is wrong or used already: show the form again with error.message(), or catch error.is_invalid_code()"
    )]
    #[status(422)]
    InvalidCode,

    /// The code is the user's email code, older than `MFA_EMAIL_CODE_MINUTES`. It counts as an
    /// attempt.
    #[error(
        "The email code expired: show the form again with error.message(), which asks for a new code, or catch error.is_expired_code()"
    )]
    #[status(422)]
    ExpiredCode,

    /// The user tried `MFA_MAX_ATTEMPTS` wrong codes this minute, or `MFA_MAX_DAILY_ATTEMPTS` today.
    /// `retry_after` is how many seconds until they may try again; the user's message gives it in
    /// minutes past 90 seconds.
    #[error(
        "Too many wrong codes: wait {retry_after} seconds, or raise MFA_MAX_ATTEMPTS or MFA_MAX_DAILY_ATTEMPTS if users trip them by honest mistakes"
    )]
    #[status(429)]
    TooManyAttempts { retry_after: u64 },

    /// The route needs the second step, and the user hasn't passed it in this session.
    #[error(
        "This route is behind RequireMfa and the user hasn't passed the challenge: send them to the challenge page and call Mfa::challenge()"
    )]
    #[status(403)]
    ChallengeRequired,

    /// The user must have MFA, their grace is over, and they have no factor.
    #[error(
        "The user must have MFA and has no factor: send them to the setup page to enable one, or change MfaServiceProvider::require()"
    )]
    #[status(403)]
    EnrollmentRequired,

    /// The route is behind `RequireMfa::step_up()`, and the challenge was passed longer than
    /// `MFA_STEP_UP_MINUTES` ago.
    #[error(
        "This route needs the challenge passed within MFA_STEP_UP_MINUTES: send the user to the challenge page again"
    )]
    #[status(403)]
    StepUpRequired,

    /// The user has no confirmed factor, or no pending one for `confirm()`.
    #[error(
        "The user has no factor to check this code against: enable one first, such as user.mfa().enable_totp(), or check user.mfa().enabled()"
    )]
    #[status(422)]
    NotEnabled,

    /// The user has the factor confirmed already. Nothing changed.
    #[error(
        "The user has {factor:?} enabled already, so nothing changed: disable it first with user.mfa().disable(), or check user.mfa().factors()"
    )]
    #[status(409)]
    AlreadyEnabled { factor: Factor },

    /// The browser's passkey answer didn't verify: a wrong origin, an unknown credential, a
    /// replayed counter, or no ceremony in the session.
    #[error(
        "The passkey answer didn't verify: check MFA_PASSKEY_ORIGIN and MFA_PASSKEY_RP_ID match the page, and that the options came from this session"
    )]
    #[status(422)]
    PasskeyRejected,

    /// An argument isn't one the call can take, as `message` says.
    #[error("{message}")]
    #[status(422)]
    Invalid { message: String },

    /// A setting isn't one the package can work with, as `message` says.
    #[error("{setting} {message}")]
    #[status(500)]
    Config { setting: String, message: String },
}

impl Error {
    /// The error of a setting that's wrong, as `message` says.
    pub(crate) fn config(setting: &str, message: impl Into<String>) -> Self {
        Self::Config {
            setting: setting.to_owned(),
            message: message.into(),
        }
    }

    /// What to tell the user, in plain words: no code, unlike the developer's `Display`. It's the
    /// `message` a JSON client gets.
    ///
    /// ```
    /// use laravel_mfa::Error;
    ///
    /// let wrong = Error::InvalidCode;
    /// assert_eq!(wrong.message(), "That code isn't right. Try again.");
    /// assert!(wrong.to_string().contains("error.is_invalid_code()"));
    /// ```
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::InvalidCode => "That code isn't right. Try again.".to_owned(),
            Self::ExpiredCode => "That code has expired. Request a new one.".to_owned(),
            Self::TooManyAttempts { retry_after } => {
                let wait = match *retry_after {
                    1 => "1 second".to_owned(),
                    seconds @ ..=90 => format!("{seconds} seconds"),
                    seconds => format!("{} minutes", seconds.div_ceil(60)),
                };
                format!("Too many tries. Try again in {wait}.")
            }
            Self::ChallengeRequired | Self::StepUpRequired => {
                "Confirm it's you with your second factor.".to_owned()
            }
            Self::EnrollmentRequired => "Set up two-factor authentication to go on.".to_owned(),
            Self::NotEnabled => "Two-factor authentication isn't set up.".to_owned(),
            Self::AlreadyEnabled { .. } => "That's set up already.".to_owned(),
            Self::PasskeyRejected => "That passkey didn't work. Try again.".to_owned(),
            Self::Invalid { .. } => "That isn't something two-factor can do.".to_owned(),
            Self::Config { .. } => "Two-factor authentication isn't set up right yet.".to_owned(),
        }
    }

    /// The body a JSON client gets: the plain [`message`](Self::message), the
    /// [`code`](Self::code) as `error`, and the refusal's fields but a `message` of its own,
    /// which the plain message says.
    pub(crate) fn body(&self) -> Value {
        let mut body = json!({ "message": self.message(), "error": self.code() });
        if let Ok(Value::Object(tagged)) = serde_json::to_value(self)
            && let Some((_, Value::Object(fields))) = tagged.into_iter().next()
        {
            for (field, value) in fields {
                if field != "message" {
                    body[field] = value;
                }
            }
        }
        body
    }

    /// The package's error inside a `laravel::Error`, as the async calls return it.
    ///
    /// ```
    /// use laravel_mfa::Error;
    ///
    /// let error: laravel::Error = Error::TooManyAttempts { retry_after: 42 }.into();
    ///
    /// assert!(matches!(Error::from_laravel(&error), Some(Error::TooManyAttempts { retry_after: 42 })));
    /// ```
    #[must_use]
    pub fn from_laravel(error: &laravel::Error) -> Option<&Self> {
        error.downcast_ref::<Self>()
    }
}

/// The checks of [`MfaError`], one per variant, each with its doc comment and example.
macro_rules! checks {
    ($($method:ident => $variant:ident,)*) => {
        /// Checks on a `laravel::Error` for each refusal, so the common case needs no `match`:
        /// `error.is_invalid_code()`. It's in the prelude. [`Error::from_laravel`] gets the
        /// refusal back, to match on its fields.
        ///
        /// ```no_run
        /// use laravel::auth::Auth;
        /// use laravel_mfa::prelude::*;
        ///
        /// # async fn example<U: HasMfa>(auth: Auth<U>) -> laravel::Result<()> {
        /// match Mfa::challenge(&auth, "123456").await {
        ///     Err(error) if error.is_too_many_attempts() => { /* ask them to wait */ }
        ///     result => { result?; }
        /// }
        /// # Ok(()) }
        /// ```
        pub trait MfaError {
            $(
                #[doc = concat!("Whether this is [`Error::", stringify!($variant), "`].")]
                ///
                /// ```
                /// use laravel_mfa::prelude::*;
                ///
                #[doc = concat!("fn refused(error: &laravel::Error) -> bool {\n    error.", stringify!($method), "()\n}")]
                /// ```
                fn $method(&self) -> bool;
            )*
        }

        impl Error {
            /// The refusal's name for a client, as JSON's `error` gives it: its variant in snake
            /// case, as its check has it, such as `invalid_code` for
            /// [`is_invalid_code`](MfaError::is_invalid_code).
            ///
            /// ```
            /// use laravel_mfa::Error;
            ///
            /// assert_eq!(Error::StepUpRequired.code(), "step_up_required");
            /// ```
            #[must_use]
            pub fn code(&self) -> &'static str {
                match self {
                    $(Self::$variant { .. } => &stringify!($method)[3..],)*
                }
            }
        }

        impl MfaError for laravel::Error {
            $(
                fn $method(&self) -> bool {
                    matches!(self.downcast_ref(), Some(Error::$variant { .. }))
                }
            )*
        }
    };
}

checks! {
    is_invalid_code => InvalidCode,
    is_expired_code => ExpiredCode,
    is_too_many_attempts => TooManyAttempts,
    is_challenge_required => ChallengeRequired,
    is_enrollment_required => EnrollmentRequired,
    is_step_up_required => StepUpRequired,
    is_not_enabled => NotEnabled,
    is_already_enabled => AlreadyEnabled,
    is_passkey_rejected => PasskeyRejected,
    is_invalid => Invalid,
    is_config => Config,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gives_json_clients_a_code_a_plain_message_and_the_fields() {
        assert_eq!(
            Error::TooManyAttempts { retry_after: 42 }.body(),
            json!({
                "message": "Too many tries. Try again in 42 seconds.",
                "error": "too_many_attempts",
                "retry_after": 42,
            })
        );
        assert_eq!(
            Error::AlreadyEnabled {
                factor: Factor::Totp
            }
            .body(),
            json!({ "message": "That's set up already.", "error": "already_enabled", "factor": "totp" })
        );
        assert_eq!(
            Error::InvalidCode.body(),
            json!({ "message": "That code isn't right. Try again.", "error": "invalid_code" })
        );
        let wait = |retry_after| Error::TooManyAttempts { retry_after }.message();
        assert_eq!(wait(1), "Too many tries. Try again in 1 second.");
        assert_eq!(wait(90), "Too many tries. Try again in 90 seconds.");
        assert_eq!(wait(91), "Too many tries. Try again in 2 minutes.");
        assert_eq!(wait(480), "Too many tries. Try again in 8 minutes.");
        let invalid = Error::Invalid {
            message: "give a name".to_owned(),
        }
        .body();
        assert_eq!(invalid["error"], "invalid");
        assert_eq!(
            invalid["message"], "That isn't something two-factor can do.",
            "the developer's message stays in the log"
        );
    }
}
