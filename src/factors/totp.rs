//! TOTP codes from an authenticator app. Step 2 builds `enable_totp`, `TotpSetup` and `verify`.

use crate::MfaFactor;

/// Whether `code` is `factor`'s code at a time step within `MFA_TOTP_WINDOW` of now, spending
/// the step with `UsedCode::spend(factor.user_id, Factor::Totp, &step)` so it passes once.
pub(crate) async fn verify(_factor: &MfaFactor, _code: &str) -> laravel::Result<bool> {
    Ok(false)
}
