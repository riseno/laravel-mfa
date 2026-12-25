//! `mfa:prune`, scheduled daily.

use laravel::console::{Console, clap};
use laravel::container::Registrar;
use laravel::db::{self, col};
use laravel::time::{Dates, ToSpan};

use crate::service_provider::Settings;
use crate::{EmailCode, Factor, MfaConfig, RememberedDevice, UsedCode};

/// Delete the rows that no longer refuse or let anything through: used codes past the time their
/// code could pass, the email codes and remembered devices that have expired, and the
/// requirements of users and organizations that are gone.
///
/// It keeps every other `mfa_requirements` row, one a user and organization: the row is when the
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
        let requirements = stale_requirements().await?;
        console.info(format!(
            "Pruned {codes} used codes, {emails} email codes, {devices} remembered devices and {requirements} requirements."
        ));
        Ok(())
    }
}

/// Delete the requirements whose grace can't apply to anyone: the provider's users who have no
/// row, and, under `Requirement::Organizations`, organizations that were purged. Another user
/// type's rows are its own application's to judge.
async fn stale_requirements() -> laravel::Result<u64> {
    let settings = laravel::resolve::<Settings>().await?;
    let pruned = db::table("mfa_requirements")
        .filter(
            col("user_type").eq(settings.user_type)
                & col("user_id").is_not_in(db::table(settings.table).select([settings.key])),
        )
        .delete()
        .await?;
    #[cfg(feature = "organization")]
    let pruned = pruned + purged_organizations(&settings).await?;
    Ok(pruned)
}

#[cfg(feature = "organization")]
async fn purged_organizations(settings: &Settings) -> laravel::Result<u64> {
    if settings.requirement != crate::Requirement::Organizations {
        return Ok(0);
    }
    use laravel::model::Model as _;
    use laravel_organization::Organization;

    let organizations = db::table(Organization::META.table).select(["id"]);
    db::table("mfa_requirements")
        .filter(col("organization_id").ne(0) & col("organization_id").is_not_in(organizations))
        .delete()
        .await
}

pub(crate) fn register(app: &mut Registrar) {
    app.commands().add::<Prune>();
    app.schedule().command("mfa:prune").daily();
}
