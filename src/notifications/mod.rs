//! The mails the package sends. Step 5 adds the notifications of a new factor or a new device.

use laravel::mail::{Mailable, Message};
use laravel::view::{data, view};

/// The mail with an email code, from `user.mfa().enable_email()` and `Mfa::send_email_code`.
/// Its view is `mfa::mail.email-code`, and the plain text body is generated from it.
///
/// ```no_run
/// use laravel::mail;
/// use laravel_mfa::EmailCodeMail;
///
/// # async fn example() -> laravel::Result<()> {
/// let mail = mail::fake();
/// // ... the user asks for a code
/// let code = mail.sent::<EmailCodeMail>()[0].mailable().code.clone();
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct EmailCodeMail {
    /// The six digits.
    pub code: String,
    /// How long the code works, from `MFA_EMAIL_CODE_MINUTES`.
    pub minutes: i64,
}

impl Mailable for EmailCodeMail {
    fn build(&self) -> laravel::Result<Message> {
        Ok(Message::new()
            .subject(format!("Your sign-in code is {}", self.code))
            .view(view(
                "mfa::mail.email-code",
                data! { code => self.code, minutes => self.minutes },
            )))
    }
}
