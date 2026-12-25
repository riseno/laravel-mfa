//! Email codes: six digits, kept as their digest, that work for `MFA_EMAIL_CODE_MINUTES` and
//! once. Sending one replaces the last, so only the newest works.

use laravel::auth::Auth;
use laravel::db::{self, values};
use laravel::mail;
use laravel::rate_limit::{self, Limit};
use laravel::time::ToSpan;

use super::crypto;
use crate::models::user::Owner;
use crate::{
    EmailCode, EmailCodeMail, Error, Factor, HasMfa, Mfa, MfaConfig, MfaFactor, UsedCode, UserMfa,
    testing,
};

impl<U: HasMfa> UserMfa<'_, U> {
    /// Turn on email codes: a pending factor, and a code mailed to `mfa_email()` for
    /// [`confirm`](Self::confirm). Calling it again mails a new code.
    ///
    /// It fails with `AlreadyEnabled` when email codes are on, `Invalid` when the user has no
    /// address, and `TooManyAttempts` past `MFA_MAX_ATTEMPTS` codes in a minute, counted with
    /// [`Mfa::send_email_code`]'s.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// user.mfa().enable_email().await?;
    /// // then, with the code from the mail:
    /// user.mfa().confirm("123456").await?;
    /// # Ok(()) }
    /// ```
    pub async fn enable_email(&self) -> laravel::Result<()> {
        let email = self.rows().filter(MfaFactor::factor.eq(Factor::Email));
        if email
            .clone()
            .filter(MfaFactor::confirmed_at.is_not_null())
            .exists()
            .await?
        {
            return Err(Error::AlreadyEnabled {
                factor: Factor::Email,
            }
            .into());
        }
        let now = laravel::now().timestamp();
        let Owner { user_type, user_id } = self.owner();
        db::table("mfa_factors")
            .insert_or_ignore(values! {
                user_type: user_type,
                user_id: user_id,
                factor: Factor::Email,
                created_at: now,
                updated_at: now,
            })
            .await?;
        send(self).await
    }
}

impl Mfa {
    /// Mail the signed-in user a new code for the challenge, replacing the last. Call it when
    /// they ask for one.
    ///
    /// It fails with `401` for a guest, `NotEnabled` when email codes aren't on, and
    /// `TooManyAttempts` past `MFA_MAX_ATTEMPTS` codes in a minute, counted with
    /// [`enable_email`](UserMfa::enable_email)'s.
    ///
    /// ```no_run
    /// use laravel::auth::Auth;
    /// use laravel::http::Redirect;
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(auth: Auth<U>) -> laravel::Result<Redirect> {
    /// Mfa::send_email_code(&auth).await?;
    /// Ok(Redirect::to("/two-factor-challenge"))
    /// # }
    /// ```
    pub async fn send_email_code<U: HasMfa>(auth: &Auth<U>) -> laravel::Result<()> {
        let Some(user) = auth.user().await? else {
            return Err(laravel_http::auth::unauthenticated());
        };
        if !MfaFactor::confirmed(user.mfa().owner())
            .filter(MfaFactor::factor.eq(Factor::Email))
            .exists()
            .await?
        {
            return Err(Error::NotEnabled.into());
        }
        send(&user.mfa()).await
    }
}

/// Draw a code, keep its digest as the user's one email code, and mail it.
async fn send<U: HasMfa>(mfa: &UserMfa<'_, U>) -> laravel::Result<()> {
    let owner = mfa.owner();
    let Owner { user_type, user_id } = owner;
    let Some(address) = mfa.user.mfa_email() else {
        return Err(Error::Invalid {
            message: "The user has no email address to send a code to: give them one, or override HasMfa::mfa_email() for a model that keeps it elsewhere".to_owned(),
        }
        .into());
    };
    let config = MfaConfig::current();
    let max = u32::try_from(config.max_attempts).unwrap_or(u32::MAX);
    if let Err(refused) = rate_limit::attempt(
        &format!("mfa:email:{user_type}:{user_id}"),
        Limit::per_minute(max),
    )
    .await?
    {
        return Err(Error::TooManyAttempts {
            retry_after: refused.retry_after().as_secs(),
        }
        .into());
    }
    // A code spent before can't pass again, so draw until it's a new one.
    let (code, code_hash) = loop {
        let code = crypto::random_string(b"0123456789", 6)?;
        let code_hash = crypto::digest(&code)?;
        let spent = UsedCode::query()
            .filter(
                UsedCode::user_type.eq(user_type)
                    & UsedCode::user_id.eq(user_id)
                    & UsedCode::factor.eq(Factor::Email)
                    & UsedCode::code.eq(&code_hash),
            )
            .exists()
            .await?;
        if !spent {
            break (code, code_hash);
        }
    };
    let now = laravel::now();
    db::table("mfa_email_codes")
        .upsert(
            values! {
                user_type: user_type,
                user_id: user_id,
                code_hash: code_hash,
                expires_at: now.checked_add(config.email_code_minutes.minutes())?.timestamp(),
                created_at: now.timestamp(),
            },
            ["user_type", "user_id"],
            ["code_hash", "expires_at", "created_at"],
        )
        .await?;
    mail::to(address).send_background(EmailCodeMail {
        code,
        minutes: config.email_code_minutes,
    })?;
    testing::emailed(owner);
    Ok(())
}

/// Whether `code` is the user's unexpired email code, spending it so it passes once.
pub(crate) async fn verify(owner: Owner, code: &str) -> laravel::Result<bool> {
    let Some(row) = EmailCode::query()
        .filter(
            EmailCode::user_type.eq(owner.user_type)
                & EmailCode::user_id.eq(owner.user_id)
                & EmailCode::expires_at.gt(laravel::now())
                & EmailCode::code_hash.is_in(crypto::digests(code.trim())?),
        )
        .first()
        .await?
    else {
        return Ok(false);
    };
    if !UsedCode::spend(
        owner.user_type,
        owner.user_id,
        Factor::Email,
        &row.code_hash,
    )
    .await?
    {
        return Ok(false);
    }
    EmailCode::query()
        // The row only while it still holds this code: one sent since keeps working.
        .filter(EmailCode::id.eq(row.id) & EmailCode::code_hash.eq(&row.code_hash))
        .delete()
        .await?;
    Ok(true)
}

/// Whether `code` is the user's email code, past its `expires_at`: refused, but a new one would
/// pass.
pub(crate) async fn expired(owner: Owner, code: &str) -> laravel::Result<bool> {
    EmailCode::query()
        .filter(
            EmailCode::user_type.eq(owner.user_type)
                & EmailCode::user_id.eq(owner.user_id)
                & EmailCode::expires_at.le(laravel::now())
                & EmailCode::code_hash.is_in(crypto::digests(code.trim())?),
        )
        .exists()
        .await
}
