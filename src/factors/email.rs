//! Email codes. Step 3 builds `enable_email`, `Mfa::send_email_code` and `verify`.

use crate::MfaFactor;

/// Whether `code` is the newest unexpired email code of `factor`'s user, spending its digest with
/// `UsedCode::spend(factor.user_id, Factor::Email, &digest)` so it passes once.
pub(crate) async fn verify(_factor: &MfaFactor, _code: &str) -> laravel::Result<bool> {
    Ok(false)
}
