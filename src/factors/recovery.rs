//! Recovery codes. Step 2 builds `generate_recovery_codes`, `recovery_codes_left` and `verify`.

/// Whether `code` is one of `user_id`'s unused recovery codes, spending it with an `UPDATE ..
/// WHERE used_at IS NULL` that one server's call changes, and dispatching `RecoveryCodeUsed`.
pub(crate) async fn verify(_user_id: i64, _code: &str) -> laravel::Result<bool> {
    Ok(false)
}
