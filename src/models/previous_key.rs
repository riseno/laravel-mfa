//! What `mfa:rekey` reads and writes.

use laravel::model::model;
use laravel::time::Timestamp;

/// An app key that was retired, encrypted under the current one: what recovery codes and device
/// tokens made under it are still looked up with.
#[model(table = "mfa_previous_keys")]
pub(crate) struct PreviousKey {
    pub(crate) id: i64,
    pub(crate) previous_key: String,
    pub(crate) created_at: Timestamp,
}

/// An `mfa_factors` row's secret as it's stored, so one another application encrypted can be
/// left alone instead of failing the read.
#[model(table = "mfa_factors")]
pub(crate) struct StoredSecret {
    pub(crate) id: i64,
    pub(crate) secret: Option<String>,
}
