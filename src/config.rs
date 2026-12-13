use laravel::config::Section;

use crate::Error;

/// The package's settings, read from the environment when the application starts:
///
/// | Variable | Default | What it sets |
/// | --- | --- | --- |
/// | `MFA_ISSUER` | the app's name | The name authenticator apps show beside the code |
/// | `MFA_TOTP_WINDOW` | `1` | How many 30-second steps before and after now a TOTP code may be from |
/// | `MFA_EMAIL_CODE_MINUTES` | `10` | How long an email code works |
/// | `MFA_MAX_ATTEMPTS` | `5` | Wrong codes a user may try a minute, across servers |
/// | `MFA_MAX_DAILY_ATTEMPTS` | `100` | Wrong codes a user may try a day, across servers |
/// | `MFA_GRACE_DAYS` | `7` | How long a user who must have MFA may sign in without it |
/// | `MFA_REMEMBER_DAYS` | `30` | How long a remembered device skips the challenge; `0` turns it off |
/// | `MFA_STEP_UP_MINUTES` | `15` | How long a passed challenge satisfies `RequireMfa::step_up()` |
/// | `MFA_PASSKEY_RP_ID` | `MFA_PASSKEY_ORIGIN`'s host | The passkeys' relying party |
/// | `MFA_PASSKEY_ORIGIN` | `APP_URL` | The origin a passkey answer must come from |
///
/// Or set them in code:
///
/// ```no_run
/// use laravel::Application;
/// use laravel_mfa::MfaConfig;
///
/// let app = Application::configure().with_config(|config, _| {
///     let mfa = config.section_mut::<MfaConfig>();
///     mfa.issuer = Some("Acme".to_owned());
///     mfa.remember_days = 0;
/// });
/// # let _ = app;
/// ```
#[derive(Clone, Debug, Section)]
#[non_exhaustive]
pub struct MfaConfig {
    /// The name authenticator apps show beside the code, the app's name unless it's set.
    #[env("MFA_ISSUER")]
    pub issuer: Option<String>,
    /// How many 30-second steps before and after now a TOTP code may be from.
    #[env("MFA_TOTP_WINDOW", default = 1)]
    pub totp_window: i64,
    /// How many minutes an email code works.
    #[env("MFA_EMAIL_CODE_MINUTES", default = 10)]
    pub email_code_minutes: i64,
    /// How many wrong codes a user may try a minute.
    #[env("MFA_MAX_ATTEMPTS", default = 5)]
    pub max_attempts: i64,
    /// How many wrong codes a user may try a day.
    #[env("MFA_MAX_DAILY_ATTEMPTS", default = 100)]
    pub max_daily_attempts: i64,
    /// How many days a user who must have MFA may sign in without it.
    #[env("MFA_GRACE_DAYS", default = 7)]
    pub grace_days: i64,
    /// How many days a remembered device skips the challenge, `0` to never remember one.
    #[env("MFA_REMEMBER_DAYS", default = 30)]
    pub remember_days: i64,
    /// How many minutes a passed challenge satisfies `RequireMfa::step_up()`.
    #[env("MFA_STEP_UP_MINUTES", default = 15)]
    pub step_up_minutes: i64,
    /// The passkeys' relying party ID, `MFA_PASSKEY_ORIGIN`'s host unless it's set.
    #[env("MFA_PASSKEY_RP_ID")]
    pub passkey_rp_id: Option<String>,
    /// The origin a passkey answer must come from, `APP_URL` unless it's set.
    #[env("MFA_PASSKEY_ORIGIN")]
    pub passkey_origin: Option<String>,
}

impl MfaConfig {
    pub(crate) fn current() -> Self {
        laravel::config().section::<Self>().clone()
    }

    /// The error that names the setting that's out of range, if any.
    pub(crate) fn check(&self) -> Result<(), Error> {
        for (setting, value, least, most, unit) in [
            ("MFA_TOTP_WINDOW", self.totp_window, 0, 10, "steps"),
            (
                "MFA_EMAIL_CODE_MINUTES",
                self.email_code_minutes,
                1,
                1_440,
                "minutes",
            ),
            ("MFA_MAX_ATTEMPTS", self.max_attempts, 1, 1_000, "attempts"),
            (
                "MFA_MAX_DAILY_ATTEMPTS",
                self.max_daily_attempts,
                1,
                100_000,
                "attempts",
            ),
            ("MFA_GRACE_DAYS", self.grace_days, 0, 3_650, "days"),
            ("MFA_REMEMBER_DAYS", self.remember_days, 0, 3_650, "days"),
            (
                "MFA_STEP_UP_MINUTES",
                self.step_up_minutes,
                1,
                1_440,
                "minutes",
            ),
        ] {
            if !(least..=most).contains(&value) {
                return Err(Error::config(
                    setting,
                    format!("is {value}: give a number of {unit} from {least} to {most}"),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_names_the_setting_out_of_range() {
        let config = MfaConfig {
            issuer: None,
            totp_window: 1,
            email_code_minutes: 10,
            max_attempts: 5,
            max_daily_attempts: 100,
            grace_days: 7,
            remember_days: 30,
            step_up_minutes: 15,
            passkey_rp_id: None,
            passkey_origin: None,
        };
        assert_eq!(config.check(), Ok(()));
        let error = MfaConfig {
            max_attempts: 0,
            ..config
        }
        .check()
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "MFA_MAX_ATTEMPTS is 0: give a number of attempts from 1 to 1000"
        );
    }
}
