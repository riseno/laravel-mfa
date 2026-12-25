//! The commands: `mfa:prune`, scheduled daily, and `mfa:rekey`.

mod prune;
mod rekey;

use laravel::container::Registrar;

/// Register the command and its schedule.
pub(crate) fn register(app: &mut Registrar) {
    prune::register(app);
    app.commands().add::<rekey::Rekey>();
}
