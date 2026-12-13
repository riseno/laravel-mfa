//! Remembered devices: a browser that passed the challenge with `.remember_device()` skips it for
//! `MFA_REMEMBER_DAYS`.

use laravel::http::Request;
use laravel::session::Session;

/// Whether `request` comes from a browser `user_id` remembered.
pub(crate) async fn recognizes(_request: &Request, _user_id: i64) -> laravel::Result<bool> {
    // Step 4: the cookie's token, looked up by its digest in `mfa_remembered_devices`.
    Ok(false)
}

/// Remember the browser of `session` for `user_id`.
pub(crate) async fn remember(_session: &Session, _user_id: i64) -> laravel::Result<()> {
    // Step 4: a `mfa_remembered_devices` row, and its token for a cookie.
    Ok(())
}
