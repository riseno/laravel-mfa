//! The keyed digests and random codes the factors share. A TOTP secret is encrypted instead, by
//! the `Encrypted` column of [`MfaFactor`](crate::MfaFactor).

use hmac::{Hmac, KeyInit, Mac};
use laravel::crypt::{Encrypter, decrypt_string};
use sha2::Sha256;

use crate::models::PreviousKey;

/// Recovery codes, without the look-alikes 0/O, 1/I/L and 2/Z, 5/S, 8/B.
pub(crate) const CODE_ALPHABET: &[u8] = b"ACDEFGHJKMNPQRTUVWXY3479";

/// The HMAC-SHA256 of `text` under the app key, in hex: what's stored of a recovery code, an
/// email code or a device token, so the database alone can't give one back.
pub(crate) fn digest(text: &str) -> laravel::Result<String> {
    let encrypter = Encrypter::from_config(&laravel::config().app)?;
    Ok(keyed(encrypter.key(), text))
}

/// `text`'s digest under the app key, then under each of `APP_PREVIOUS_KEYS`, to look a stored
/// digest up with `whereIn` after a key rotation.
pub(crate) fn digests(text: &str) -> laravel::Result<Vec<String>> {
    let encrypter = Encrypter::from_config(&laravel::config().app)?;
    Ok(encrypter.keys().map(|key| keyed(key, text)).collect())
}

/// [`digests`], then `text`'s digest under each key `mfa:rekey` kept, for what outlives
/// `APP_PREVIOUS_KEYS`: recovery codes and device tokens, which only their HMAC is stored of.
pub(crate) async fn stored_digests(text: &str) -> laravel::Result<Vec<String>> {
    let mut digests = digests(text)?;
    digests.extend(
        kept_keys()
            .await?
            .into_iter()
            .map(|(_, key)| keyed(&key, text)),
    );
    Ok(digests)
}

/// The keys `mfa:rekey` kept that this application can read, with their rows' IDs.
pub(crate) async fn kept_keys() -> laravel::Result<Vec<(i64, Vec<u8>)>> {
    Ok(PreviousKey::query()
        .get()
        .await?
        .into_iter()
        .filter_map(|row| {
            let key = hex::decode(decrypt_string(&row.previous_key).ok()?).ok()?;
            Some((row.id, key))
        })
        .collect())
}

fn keyed(key: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(text.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// `length` characters from `alphabet`, each as likely, from the operating system's randomness.
pub(crate) fn random_string(alphabet: &[u8], length: usize) -> laravel::Result<String> {
    // Bytes at or past the last whole multiple of the alphabet's length are dropped, so `%`
    // favours no character.
    let limit = 256 - 256 % alphabet.len();
    let mut text = String::with_capacity(length);
    let mut byte = [0];
    while text.len() < length {
        getrandom::fill(&mut byte)?;
        if usize::from(byte[0]) < limit {
            text.push(char::from(alphabet[usize::from(byte[0]) % alphabet.len()]));
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_digests_and_random_codes() {
        assert_eq!(keyed(b"key", "K7Q2M-9XAB4"), keyed(b"key", "K7Q2M-9XAB4"));
        assert_ne!(keyed(b"key", "K7Q2M-9XAB4"), keyed(b"other", "K7Q2M-9XAB4"));
        assert_eq!(keyed(b"key", "").len(), 64);

        let code = random_string(CODE_ALPHABET, 10).unwrap();
        assert_eq!(code.len(), 10);
        assert!(code.bytes().all(|byte| CODE_ALPHABET.contains(&byte)));
        assert!(
            random_string(b"0123456789", 6)
                .unwrap()
                .parse::<u32>()
                .is_ok()
        );
    }
}
