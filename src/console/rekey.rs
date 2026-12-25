//! `mfa:rekey`, run after `APP_KEY` changes, while `APP_PREVIOUS_KEYS` still holds the old one.

use laravel::console::{Console, clap};
use laravel::crypt::{Encrypter, decrypt_string, encrypt_string};
use laravel::db::{self, values};

use crate::factors::crypto;
use crate::models::{PreviousKey, StoredSecret};

/// Make everything outlive `APP_PREVIOUS_KEYS`: encrypt the TOTP secrets and look passkeys up
/// under the current key, and keep the previous keys, encrypted under the current one, for the
/// recovery codes and device tokens, whose HMACs are all that's stored.
///
/// Running it again changes nothing that matters. It leaves what this application's keys can't
/// read, which is another application's.
#[derive(clap::Parser)]
#[command(name = "mfa:rekey")]
pub(crate) struct Rekey;

#[laravel::console::command]
impl Rekey {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let kept = keep_previous_keys().await?;
        let secrets = secrets().await?;
        #[cfg(feature = "passkeys")]
        let passkeys = crate::factors::passkeys::rekey().await?;
        #[cfg(not(feature = "passkeys"))]
        let passkeys = 0;
        console.info(format!(
            "Kept {kept} previous keys, re-encrypted {secrets} TOTP secrets and re-keyed {passkeys} passkeys."
        ));
        Ok(())
    }
}

/// Add each of `APP_PREVIOUS_KEYS` to the kept keys, after moving those to the current key, and
/// return how many were added.
async fn keep_previous_keys() -> laravel::Result<usize> {
    let mut known = Vec::new();
    for (id, key) in crypto::kept_keys().await? {
        PreviousKey::query()
            .filter(PreviousKey::id.eq(id))
            .update_values(values! { previous_key: encrypt_string(&hex::encode(&key))? })
            .await?;
        known.push(key);
    }
    let encrypter = Encrypter::from_config(&laravel::config().app)?;
    let mut added = 0;
    for key in encrypter.keys().skip(1) {
        if !known.iter().any(|known| known == key) {
            db::table("mfa_previous_keys")
                .insert(values! {
                    previous_key: encrypt_string(&hex::encode(key))?,
                    created_at: laravel::now().timestamp(),
                })
                .await?;
            added += 1;
        }
    }
    Ok(added)
}

/// Encrypt every TOTP secret this application can read under the current key.
async fn secrets() -> laravel::Result<u64> {
    let mut changed = 0;
    // ponytail: every secret in one read; read in chunks if the table outgrows memory.
    for row in StoredSecret::query()
        .filter(StoredSecret::secret.is_not_null())
        .get()
        .await?
    {
        let Some(old) = row.secret else { continue };
        let Ok(secret) = decrypt_string(&old) else {
            continue;
        };
        // Only while it holds what was read: a secret set up since is left.
        changed += StoredSecret::query()
            .filter(StoredSecret::id.eq(row.id) & StoredSecret::secret.eq(old))
            .update_values(values! { secret: encrypt_string(&secret)? })
            .await?;
    }
    Ok(changed)
}
