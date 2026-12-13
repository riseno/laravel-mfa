#![doc = include_str!("../README.md")]

mod config;
mod console;
mod error;
mod events;
mod factors;
mod http;
mod integrations;
mod models;
mod notifications;
mod policy;
mod service_provider;
pub mod testing;

pub use config::MfaConfig;
pub use error::{Error, MfaError};
pub use events::{
    ChallengeFailed, ChallengePassed, DeviceRemembered, FactorDisabled, FactorEnabled,
    RecoveryCodeUsed, RecoveryCodesGenerated,
};
pub use factors::{Factor, Mfa, totp::TotpSetup};
pub use http::{PendingChallenge, ProtectSetup, RequireMfa, RequireStepUp};
pub use models::*;
pub use notifications::{EmailCodeMail, FactorEnabledMail, RecoveryCodeUsedMail};
pub use policy::Requirement;
pub use service_provider::MfaServiceProvider;

/// What most code needs: `use laravel_mfa::prelude::*;`.
pub mod prelude {
    #[cfg(feature = "passkeys")]
    pub use crate::Passkey;
    pub use crate::{
        EmailCodeMail, Error, Factor, FactorEnabledMail, HasMfa, Mfa, MfaError, MfaServiceProvider,
        ProtectSetup, RecoveryCodeUsedMail, RememberedDevice, RequireMfa, RequireStepUp,
        Requirement, TotpSetup,
    };
}
