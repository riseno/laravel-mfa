//! The scheduled command: `mfa:prune` daily.

mod prune;

use laravel::container::Registrar;

/// Register the command and its schedule.
pub(crate) fn register(app: &mut Registrar) {
    prune::register(app);
}
