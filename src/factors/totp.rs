//! TOTP codes from an authenticator app: `enable_totp`, the `TotpSetup` it returns, and the check
//! behind `confirm` and the challenge.

use laravel::crypt::encrypt_string;
use laravel::db::{self, values};
use qrcode::QrCode;
use qrcode::render::svg;
use totp_rs::{Builder, Secret};

use crate::config::MfaConfig;
use crate::models::user::Owner;
use crate::{Error, Factor, HasMfa, MfaFactor, UsedCode, UserMfa};

/// A new secret for the user's authenticator app, from
/// [`enable_totp`](UserMfa::enable_totp). Show the QR code, with the secret for typing in, then
/// [`confirm`](UserMfa::confirm) the first code the app shows.
///
/// ```no_run
/// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
/// let setup = user.mfa().enable_totp().await?;
/// let page = format!("{}<p>Or type in {}</p>", setup.qr_svg(), setup.secret);
/// # Ok(()) }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct TotpSetup {
    /// The secret in base32, for typing in when the camera can't scan the QR code.
    pub secret: String,
    /// The `otpauth://totp/..` URL that the QR code carries.
    pub url: String,
}

impl TotpSetup {
    /// The QR code of [`url`](Self::url), as an SVG image to put in the page.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// let svg = user.mfa().enable_totp().await?.qr_svg();
    /// assert!(svg.starts_with("<?xml"));
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn qr_svg(&self) -> String {
        QrCode::new(&self.url)
            .expect("an otpauth URL is far shorter than a QR code holds")
            .render::<svg::Color>()
            .min_dimensions(200, 200)
            .build()
    }
}

impl<U: HasMfa> UserMfa<'_, U> {
    /// Start setting up an authenticator app: a new secret, pending until
    /// [`confirm`](Self::confirm) gets a code from it. Calling it again before then replaces the
    /// secret, so only the newest QR code works.
    ///
    /// The app shows `MFA_ISSUER`, or the app's name, beside the user's email. It fails with
    /// `AlreadyEnabled` when the user's TOTP is confirmed: `disable(Factor::Totp)` first to move
    /// it to a new app.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// let setup = user.mfa().enable_totp().await?;
    /// // Show setup.qr_svg() and setup.secret, then confirm() the code the user types.
    /// # Ok(()) }
    /// ```
    pub async fn enable_totp(&self) -> laravel::Result<TotpSetup> {
        let Owner { user_type, user_id } = self.owner();
        let issuer = MfaConfig::current()
            .issuer
            .unwrap_or_else(|| laravel::config().app.name.clone());
        if issuer.contains(':') {
            return Err(Error::config(
                "MFA_ISSUER",
                format!("is {issuer:?}: give a name without a colon, which apps read as its end"),
            )
            .into());
        }
        let secret = Secret::generate();
        let base32 = secret.to_base32();
        let url = Builder::new()
            .with_secret(secret)
            .with_issuer(Some(issuer))
            .with_account_name(self.user.mfa_email().unwrap_or_else(|| user_id.to_string()))
            .build()?
            .to_url()?;

        let encrypted = encrypt_string(&base32)?;
        let now = laravel::now().timestamp();
        let inserted = db::table("mfa_factors")
            .insert_or_ignore(values! {
                user_type: user_type,
                user_id: user_id,
                factor: Factor::Totp,
                secret: encrypted.clone(),
                created_at: now,
                updated_at: now,
            })
            .await?;
        // The user has a TOTP row already: a pending one takes the new secret, and a confirmed
        // one changes no row. The ciphertext always differs, so MySQL counts the row changed.
        if inserted == 0
            && self
                .rows()
                .filter(MfaFactor::factor.eq(Factor::Totp) & MfaFactor::confirmed_at.is_null())
                .update_values(values! { secret: encrypted, updated_at: now })
                .await?
                == 0
        {
            return Err(Error::AlreadyEnabled {
                factor: Factor::Totp,
            }
            .into());
        }
        Ok(TotpSetup {
            secret: base32,
            url,
        })
    }
}

/// Whether `code` is `factor`'s code at a time step within `MFA_TOTP_WINDOW` of now, spending
/// the row's step, as `"{factor.id}:{step}"`, so it passes once: a re-enabled app is a new row,
/// whose codes pass in the step the old one's last code was spent.
pub(crate) async fn verify(owner: Owner, factor: &MfaFactor, code: &str) -> laravel::Result<bool> {
    let Some(secret) = &factor.secret else {
        return Ok(false);
    };
    let window = u16::try_from(MfaConfig::current().totp_window).unwrap_or(0);
    let totp = Builder::new()
        .with_secret(Secret::try_from_base32(secret.as_str())?)
        .with_skew(window)
        .build()?;
    // Apps show the code as "123 456".
    let code: String = code.split_whitespace().collect();
    let now = laravel::now().timestamp();
    let Some(step) = totp.check(&code, now.as_second().cast_unsigned()) else {
        return Ok(false);
    };
    let spent = format!("{}:{step}", factor.id);
    if !UsedCode::spend(owner.user_type, owner.user_id, Factor::Totp, &spent).await? {
        return Ok(false);
    }
    MfaFactor::query()
        .filter(MfaFactor::id.eq(factor.id))
        .update_values(values! { last_used_at: now, updated_at: now })
        .await?;
    Ok(true)
}
