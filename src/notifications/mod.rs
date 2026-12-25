//! The mails the package sends: the email code, and, with the provider's `.notify()`, the news
//! that a factor was turned on or a recovery code was used.

use laravel::db::{self, col};
use laravel::event::Event;
use laravel::mail::{self, Mailable, Message};
use laravel::view::{data, view};

use crate::{Factor, FactorEnabled, HasMfa, RecoveryCodeUsed};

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

/// The mail that tells a user a factor was turned on, sent to `mfa_email()` when the provider is
/// given `.notify()`. Its view is `mfa::mail.factor-enabled`.
///
/// ```no_run
/// use laravel::mail;
/// use laravel_mfa::{Factor, FactorEnabledMail};
///
/// # async fn example() -> laravel::Result<()> {
/// let mail = mail::fake();
/// // ... the user confirms an authenticator app
/// mail.assert_sent_where::<FactorEnabledMail>(|sent| sent.mailable().factor == Factor::Totp);
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FactorEnabledMail {
    /// The factor that was turned on.
    pub factor: Factor,
}

impl Mailable for FactorEnabledMail {
    fn build(&self) -> laravel::Result<Message> {
        let factor = match self.factor {
            Factor::Totp => "an authenticator app",
            Factor::RecoveryCode => "recovery codes",
            Factor::Email => "email codes",
            Factor::Passkey => "a passkey",
        };
        Ok(Message::new()
            .subject("Two-factor sign-in was turned on")
            .view(view("mfa::mail.factor-enabled", data! { factor => factor })))
    }
}

/// The mail that tells a user one of their recovery codes was used, and how many are left, sent
/// to `mfa_email()` when the provider is given `.notify()`. Its view is
/// `mfa::mail.recovery-code-used`.
///
/// ```no_run
/// use laravel::mail;
/// use laravel_mfa::RecoveryCodeUsedMail;
///
/// # async fn example() -> laravel::Result<()> {
/// let mail = mail::fake();
/// // ... the user signs in with a recovery code
/// let left = mail.sent::<RecoveryCodeUsedMail>()[0].mailable().left;
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RecoveryCodeUsedMail {
    /// The codes the user has left.
    pub left: u64,
}

impl Mailable for RecoveryCodeUsedMail {
    fn build(&self) -> laravel::Result<Message> {
        Ok(Message::new()
            .subject("A recovery code was used to sign in")
            .view(view(
                "mfa::mail.recovery-code-used",
                data! { left => self.left },
            )))
    }
}

/// Mail [`FactorEnabledMail`]: a listener `.notify()` registers.
pub(crate) async fn factor_enabled<U: HasMfa>(event: Event<FactorEnabled>) {
    let factor = event.factor;
    notify::<U>(event.user_type, event.user_id, FactorEnabledMail { factor }).await;
}

/// Mail [`RecoveryCodeUsedMail`]: a listener `.notify()` registers.
pub(crate) async fn recovery_code_used<U: HasMfa>(event: Event<RecoveryCodeUsed>) {
    let mail = RecoveryCodeUsedMail { left: event.left };
    notify::<U>(event.user_type, event.user_id, mail).await;
}

/// Mail `mailable` to `user_id`'s `mfa_email()`, if they have one, in the background. The events
/// that call it are held until their transaction commits, where a listener's error would fail
/// the sign-in that spent a code, so a failure is reported instead.
async fn notify<U: HasMfa>(user_type: &str, user_id: i64, mailable: impl Mailable) {
    // Another user type's ID names someone else in `U`'s table.
    if user_type != U::META.morph {
        return;
    }
    let sent = async {
        let user = db::table(U::META.table)
            .filter(col(U::META.key.name()).eq(user_id))
            .first::<U>()
            .await?;
        if let Some(address) = user.and_then(|user| user.mfa_email()) {
            mail::to(address).send_background(mailable)?;
        }
        Ok::<_, laravel::Error>(())
    };
    if let Err(error) = sent.await {
        laravel::report(error);
    }
}
