//! `mfa:prune`, scheduled daily.

use laravel::console::{Console, clap};
use laravel::container::Registrar;
use laravel::time::{Dates, ToSpan};

use crate::{EmailCode, Factor, MfaConfig, RememberedDevice, UsedCode};

/// Delete the rows that no longer refuse or let anything through: used codes past the time their
/// code could pass, and the email codes and remembered devices that have expired.
///
/// It keeps every `mfa_requirements` row, one a user and organization: the row is when the
/// user's grace started, so deleting it would start a new grace.
#[derive(clap::Parser)]
#[command(name = "mfa:prune")]
pub(crate) struct Prune;

#[laravel::console::command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let config = MfaConfig::current();
        let now = laravel::now().timestamp();
        // A TOTP step passes within `MFA_TOTP_WINDOW` steps of now, so a step spent at the edge
        // of the window could pass again until two windows later; one more step covers servers
        // whose clocks are a little apart.
        let totp = now.minus(((2 * config.totp_window + 2) * 30).seconds());
        // An email code expires `MFA_EMAIL_CODE_MINUTES` after it's sent.
        let email = now.minus(config.email_code_minutes.minutes());
        // A passkey challenge is in the session it was given to, which a copy of its cookie
        // keeps for `SESSION_LIFETIME`.
        let lifetime = i64::try_from(laravel::config().session.lifetime.as_secs())?;
        let passkey = now.minus(lifetime.seconds());
        let codes = UsedCode::query()
            .filter(
                (UsedCode::factor.eq(Factor::Totp) & UsedCode::used_at.le(totp))
                    | (UsedCode::factor.eq(Factor::Email) & UsedCode::used_at.le(email))
                    | (UsedCode::factor.eq(Factor::Passkey) & UsedCode::used_at.le(passkey)),
            )
            .delete()
            .await?;
        let emails = EmailCode::query()
            .filter(EmailCode::expires_at.le(now))
            .delete()
            .await?;
        let devices = RememberedDevice::query()
            .filter(RememberedDevice::expires_at.le(now))
            .delete()
            .await?;
        console.info(format!(
            "Pruned {codes} used codes, {emails} email codes and {devices} remembered devices."
        ));
        Ok(())
    }
}

pub(crate) fn register(app: &mut Registrar) {
    app.commands().add::<Prune>();
    app.schedule().command("mfa:prune").daily();
}
