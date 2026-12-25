//! Passkeys, with feature `passkeys`: registration, the second step and passwordless sign-in.
//! Each ceremony's state is in the session between its two requests, so any server finishes what
//! another started, and each challenge passes once.

use laravel::auth::Auth;
use laravel::config::Config;
use laravel::db::{self, col, values};
use laravel::session::Session;
use serde_json::Value;
use url::Url;
use webauthn_rs::prelude::Passkey as Credential;
use webauthn_rs::prelude::{
    AuthenticationResult, DiscoverableAuthentication, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, Uuid, Webauthn, WebauthnBuilder,
};

use super::crypto;
use crate::http::challenge;
use crate::models::user::Owner;
use crate::{
    ChallengeFailed, ChallengePassed, Error, Factor, FactorDisabled, FactorEnabled, HasMfa, Mfa,
    MfaConfig, MfaFactor, Passkey, UsedCode, UserMfa,
};

/// The session keys of the ceremonies' state.
const REGISTRATION: &str = "mfa.passkey.registration";
const CHALLENGE: &str = "mfa.passkey.challenge";
const LOGIN: &str = "mfa.passkey.login";

impl<U: HasMfa> UserMfa<'_, U> {
    /// The options for `navigator.credentials.create()`, to add a passkey with
    /// [`add_passkey`](Self::add_passkey). The user's passkeys are excluded, so a device isn't
    /// added twice.
    ///
    /// ```no_run
    /// use laravel::http::Json;
    ///
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<Json<serde_json::Value>> {
    /// Ok(Json(user.mfa().passkey_options().await?))
    /// # }
    /// ```
    pub async fn passkey_options(&self) -> laravel::Result<Value> {
        let session = session("user.mfa().passkey_options()")?;
        let rows = self.passkeys().await?;
        let handle = match rows.first() {
            Some(row) => Uuid::parse_str(&row.user_handle)?,
            None => Uuid::new_v4(),
        };
        let exclude = credentials(&rows)?
            .iter()
            .map(|credential| credential.cred_id().clone())
            .collect();
        let name = self
            .user
            .mfa_email()
            .unwrap_or_else(|| self.owner().user_id.to_string());
        let (options, state) =
            webauthn()?.start_passkey_registration(handle, &name, &name, Some(exclude))?;
        session.put(REGISTRATION, (handle, state));
        Ok(serde_json::to_value(options)?)
    }

    /// Add the passkey the browser made from [`passkey_options`](Self::passkey_options), as
    /// `name`. The first turns passkeys on, with `FactorEnabled`.
    ///
    /// It fails with `PasskeyRejected` when the answer doesn't verify, isn't to this session's
    /// options, or is a passkey added already, and with `Invalid` for a name of more than 255
    /// characters.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa, credential: serde_json::Value) -> laravel::Result<()> {
    /// let passkey = user.mfa().add_passkey("MacBook", credential).await?;
    /// # Ok(()) }
    /// ```
    pub async fn add_passkey(&self, name: &str, credential: Value) -> laravel::Result<Passkey> {
        // `mfa_passkeys.name` is a `varchar(255)`, and `insert_or_ignore` is `INSERT IGNORE` on
        // MySQL, which would cut a longer name and write it.
        if name.chars().count() > 255 {
            return Err(Error::Invalid {
                message: "A passkey's name takes at most 255 characters: shorten it".to_owned(),
            }
            .into());
        }
        let session = session("user.mfa().add_passkey()")?;
        let (Some((handle, state)), Ok(credential)) = (
            session.pull::<(Uuid, PasskeyRegistration)>(REGISTRATION),
            serde_json::from_value::<RegisterPublicKeyCredential>(credential),
        ) else {
            return Err(Error::PasskeyRejected.into());
        };
        let Ok(passkey) = webauthn()?.finish_passkey_registration(&credential, &state) else {
            return Err(Error::PasskeyRejected.into());
        };
        let owner = self.owner();
        let Owner { user_type, user_id } = owner;
        let credential_hash = crypto::digest(&hex::encode(passkey.cred_id()))?;
        let now = laravel::now().timestamp();
        let added = db::table("mfa_passkeys")
            .insert_or_ignore(values! {
                user_type: user_type,
                user_id: user_id,
                name: name,
                credential_hash: credential_hash.clone(),
                user_handle: handle.to_string(),
                passkey: serde_json::to_string(&passkey)?,
                created_at: now,
                updated_at: now,
            })
            .await?;
        if added == 0 {
            return Err(Error::PasskeyRejected.into());
        }
        // Of two first passkeys added at once, one adds the factor and tells the listeners.
        if turn_on(owner).await? == 1 {
            FactorEnabled {
                user_type,
                user_id,
                factor: Factor::Passkey,
            }
            .dispatch()
            .await?;
        }
        Passkey::query()
            .filter(Passkey::credential_hash.eq(credential_hash))
            .first_or_fail()
            .await
    }

    /// The user's passkeys, the first added first.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// for passkey in user.mfa().passkeys().await? {
    ///     println!("{}, last used {:?}", passkey.name, passkey.last_used_at);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn passkeys(&self) -> laravel::Result<Vec<Passkey>> {
        owned(self.owner()).oldest(Passkey::created_at).get().await
    }

    /// Remove the user's passkey `id`. The last turns passkeys off, with `FactorDisabled`, as
    /// [`disable`](Self::disable) does. Nothing changes when it isn't one of theirs.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa, id: i64) -> laravel::Result<()> {
    /// user.mfa().remove_passkey(id).await?;
    /// # Ok(()) }
    /// ```
    pub async fn remove_passkey(&self, id: i64) -> laravel::Result<()> {
        let owner = self.owner();
        let Owner { user_type, user_id } = owner;
        let mine = owned(owner);
        if mine.clone().filter(Passkey::id.eq(id)).delete().await? == 0 {
            return Ok(());
        }
        if mine.clone().exists().await? {
            return Ok(());
        }
        let disabled = self
            .rows()
            .filter(MfaFactor::factor.eq(Factor::Passkey))
            .delete()
            .await?;
        // A passkey added meanwhile found passkeys on and left them so: they go back on.
        if mine.exists().await? {
            turn_on(owner).await?;
            return Ok(());
        }
        if disabled == 1 {
            self.forget_ways_around().await?;
            FactorDisabled {
                user_type,
                user_id,
                factor: Factor::Passkey,
            }
            .dispatch()
            .await?;
        }
        Ok(())
    }
}

impl Mfa {
    /// The options for `navigator.credentials.get()` in the challenge, for the signed-in user's
    /// passkeys. [`challenge_passkey`](Mfa::challenge_passkey) takes the answer.
    ///
    /// It fails with `401` for a guest and `NotEnabled` for a user without a passkey.
    ///
    /// ```no_run
    /// use laravel::auth::Auth;
    /// use laravel::http::Json;
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(auth: Auth<U>) -> laravel::Result<Json<serde_json::Value>> {
    /// Ok(Json(Mfa::challenge_options(&auth).await?))
    /// # }
    /// ```
    pub async fn challenge_options<U: HasMfa>(auth: &Auth<U>) -> laravel::Result<Value> {
        let Some(user) = auth.user().await? else {
            return Err(laravel_http::auth::unauthenticated());
        };
        let session = session("Mfa::challenge_options")?;
        let credentials = credentials(&user.mfa().passkeys().await?)?;
        if credentials.is_empty() {
            return Err(Error::NotEnabled.into());
        }
        let (options, state) = webauthn()?.start_passkey_authentication(&credentials)?;
        session.put(CHALLENGE, state);
        Ok(serde_json::to_value(options)?)
    }

    /// Check the browser's answer to [`challenge_options`](Mfa::challenge_options) for the
    /// signed-in user, as [`challenge`](Mfa::challenge) checks a code. Passing it lets them
    /// through `RequireMfa`.
    ///
    /// It fails with `401` for a guest, `PasskeyRejected` when the answer doesn't verify or was
    /// used already, and `TooManyAttempts` after `MFA_MAX_ATTEMPTS` tries in a minute or
    /// `MFA_MAX_DAILY_ATTEMPTS` in a day.
    ///
    /// ```no_run
    /// use laravel::auth::Auth;
    /// use laravel::http::{Json, Redirect};
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(auth: Auth<U>, Json(credential): Json<serde_json::Value>) -> laravel::Result<Redirect> {
    /// Mfa::challenge_passkey(&auth, credential).await?;
    /// Ok(Redirect::to("/dashboard"))
    /// # }
    /// ```
    pub async fn challenge_passkey<U: HasMfa>(
        auth: &Auth<U>,
        credential: Value,
    ) -> laravel::Result<Factor> {
        let Some(user) = auth.user().await? else {
            return Err(laravel_http::auth::unauthenticated());
        };
        let session = session("Mfa::challenge_passkey")?;
        let owner = user.mfa().owner();
        challenge::attempt(owner).await?;
        let (Some(state), Ok(credential)) = (
            session.pull::<PasskeyAuthentication>(CHALLENGE),
            serde_json::from_value::<PublicKeyCredential>(credential),
        ) else {
            return failed(owner).await;
        };
        let Some(row) = find(&credential)?
            .filter(Passkey::user_type.eq(owner.user_type) & Passkey::user_id.eq(owner.user_id))
            .first()
            .await?
        else {
            return failed(owner).await;
        };
        let passed = match webauthn()?.finish_passkey_authentication(&credential, &state) {
            Ok(result) => used(&row, &credential, &result).await?,
            Err(_) => false,
        };
        if !passed {
            return failed(owner).await;
        }
        pass(&session, owner).await?;
        Ok(Factor::Passkey)
    }

    /// The options for `navigator.credentials.get()` on the sign-in page, for any of the site's
    /// passkeys, with conditional mediation so the browser offers them in the username field.
    /// [`login`](Mfa::login) takes the answer.
    ///
    /// ```no_run
    /// use laravel::http::Json;
    /// use laravel_mfa::Mfa;
    ///
    /// # async fn example() -> laravel::Result<Json<serde_json::Value>> {
    /// Ok(Json(Mfa::login_options().await?))
    /// # }
    /// ```
    pub async fn login_options() -> laravel::Result<Value> {
        let session = session("Mfa::login_options")?;
        let (options, state) = webauthn()?.start_discoverable_authentication()?;
        session.put(LOGIN, state);
        Ok(serde_json::to_value(options)?)
    }

    /// Sign in the passkey's user from the browser's answer to
    /// [`login_options`](Mfa::login_options), and return them. The passkey verified the user, so
    /// it passes the second step too.
    ///
    /// It fails with `PasskeyRejected` when the answer doesn't verify, is for no passkey here, or
    /// was used already, and `TooManyAttempts` after `MFA_MAX_ATTEMPTS` tries in a minute or
    /// `MFA_MAX_DAILY_ATTEMPTS` in a day.
    ///
    /// ```no_run
    /// use laravel::auth::Auth;
    /// use laravel::http::{Json, Redirect};
    /// use laravel_mfa::prelude::*;
    ///
    /// # async fn example<U: HasMfa>(auth: Auth<U>, Json(credential): Json<serde_json::Value>) -> laravel::Result<Redirect> {
    /// Mfa::login(&auth, credential).await?;
    /// Ok(Redirect::to("/dashboard"))
    /// # }
    /// ```
    pub async fn login<U: HasMfa>(auth: &Auth<U>, credential: Value) -> laravel::Result<U> {
        let session = session("Mfa::login")?;
        let (Some(state), Ok(credential)) = (
            session.pull::<DiscoverableAuthentication>(LOGIN),
            serde_json::from_value::<PublicKeyCredential>(credential),
        ) else {
            return Err(Error::PasskeyRejected.into());
        };
        let webauthn = webauthn()?;
        let row = match webauthn.identify_discoverable_authentication(&credential) {
            Ok((handle, _)) => {
                find(&credential)?
                    .filter(
                        Passkey::user_type.eq(U::META.morph)
                            & Passkey::user_handle.eq(handle.to_string()),
                    )
                    .first()
                    .await?
            }
            Err(_) => None,
        };
        let Some(row) = row else {
            return Err(Error::PasskeyRejected.into());
        };
        let user_id = row.user_id;
        let owner = Owner {
            user_type: U::META.morph,
            user_id,
        };
        challenge::attempt(owner).await?;
        let stored: Credential = serde_json::from_str(&row.passkey)?;
        let passed =
            match webauthn.finish_discoverable_authentication_v2(&credential, state, &stored) {
                Ok(result) => used(&row, &credential, &result).await?,
                Err(_) => false,
            };
        if !passed {
            return failed(owner).await;
        }
        let Some(user) = db::table(U::META.table)
            .filter(col(U::META.key.name()).eq(user_id))
            .first::<U>()
            .await?
        else {
            return Err(Error::PasskeyRejected.into());
        };
        auth.login(&user).await?;
        pass(&session, owner).await?;
        Ok(user)
    }
}

/// `owner`'s passkeys.
fn owned(owner: Owner) -> db::Builder<Passkey> {
    Passkey::query()
        .filter(Passkey::user_type.eq(owner.user_type) & Passkey::user_id.eq(owner.user_id))
}

/// Turn passkeys on for `owner`, unless they are: the number of rows added.
async fn turn_on(owner: Owner) -> laravel::Result<u64> {
    let Owner { user_type, user_id } = owner;
    let now = laravel::now().timestamp();
    db::table("mfa_factors")
        .insert_or_ignore(values! {
            user_type: user_type,
            user_id: user_id,
            factor: Factor::Passkey,
            confirmed_at: now,
            created_at: now,
            updated_at: now,
        })
        .await
}

fn webauthn() -> laravel::Result<Webauthn> {
    relying_party(&MfaConfig::current(), &laravel::config())
}

/// The relying party: `MFA_PASSKEY_RP_ID`, the origin's host unless it's set, for
/// `MFA_PASSKEY_ORIGIN`, `APP_URL` unless it's set. Boot checks it.
pub(crate) fn relying_party(mfa: &MfaConfig, config: &Config) -> laravel::Result<Webauthn> {
    let origin = mfa.passkey_origin.as_deref().unwrap_or(&config.app.url);
    let Ok(origin) = Url::parse(origin) else {
        return Err(Error::config(
            "MFA_PASSKEY_ORIGIN",
            format!("is {origin:?}, which isn't a URL: give the page's origin, such as https://example.com"),
        )
        .into());
    };
    let rp_id = mfa
        .passkey_rp_id
        .as_deref()
        .or(origin.host_str())
        .unwrap_or_default();
    let name = mfa.issuer.as_deref().unwrap_or(&config.app.name);
    WebauthnBuilder::new(rp_id, &origin)
        .and_then(|builder| builder.rp_name(name).build())
        .map_err(|_| {
            Error::config(
                "MFA_PASSKEY_RP_ID",
                format!("is {rp_id:?}, which isn't {origin}'s host or a parent of it: give the site's domain, such as example.com"),
            )
            .into()
        })
}

/// The request's session, which keeps a ceremony between its two requests.
fn session(call: &str) -> laravel::Result<Session> {
    challenge::session().ok_or_else(|| {
        laravel::Error::msg(format!(
            "{call} needs a session: use it in routes of the `web` group, which start one"
        ))
    })
}

/// The credentials webauthn-rs keeps, of `rows`.
fn credentials(rows: &[Passkey]) -> laravel::Result<Vec<Credential>> {
    rows.iter()
        .map(|row| Ok(serde_json::from_str(&row.passkey)?))
        .collect()
}

/// The passkey `credential` names, under any of the app's keys.
fn find(credential: &PublicKeyCredential) -> laravel::Result<db::Builder<Passkey>> {
    let digests = crypto::digests(&hex::encode(credential.get_credential_id()))?;
    Ok(Passkey::query().filter(Passkey::credential_hash.is_in(digests)))
}

/// Record that `row` answered with `result`: once for the challenge it signed, and with a counter
/// past the stored one, so a replay or a cloned authenticator is refused even when two servers
/// verify at once. A passkey that keeps its counter at 0, as synced ones do, passes on the first.
async fn used(
    row: &Passkey,
    credential: &PublicKeyCredential,
    result: &AuthenticationResult,
) -> laravel::Result<bool> {
    // Verifying the answer showed this is the challenge the session's ceremony gave.
    let client: Value = serde_json::from_slice(&credential.response.client_data_json)?;
    let Some(signed) = client["challenge"].as_str() else {
        return Ok(false);
    };
    if !UsedCode::spend(
        &row.user_type,
        row.user_id,
        Factor::Passkey,
        &crypto::digest(signed)?,
    )
    .await?
    {
        return Ok(false);
    }
    let mut stored: Credential = serde_json::from_str(&row.passkey)?;
    stored.update_credential(result);
    let counter = i64::from(result.counter());
    let unchanged = if counter == 0 {
        Passkey::sign_count.eq(0)
    } else {
        Passkey::sign_count.lt(counter)
    };
    let now = laravel::now().timestamp();
    let updated = Passkey::query()
        .filter(Passkey::id.eq(row.id) & unchanged)
        .update_values(values! {
            sign_count: counter,
            passkey: serde_json::to_string(&stored)?,
            last_used_at: now,
            updated_at: now,
        })
        .await?;
    Ok(updated == 1)
}

/// Look every passkey up under the current key, for `mfa:rekey`: the credential ID is in what's
/// stored. One whose digest none of this application's keys made is left alone.
pub(crate) async fn rekey() -> laravel::Result<u64> {
    let mut changed = 0;
    for row in Passkey::query().get().await? {
        let stored: Credential = serde_json::from_str(&row.passkey)?;
        let id = hex::encode(stored.cred_id());
        let current = crypto::digest(&id)?;
        if row.credential_hash != current && crypto::digests(&id)?.contains(&row.credential_hash) {
            changed += Passkey::query()
                .filter(Passkey::id.eq(row.id))
                .update_values(values! { credential_hash: current })
                .await?;
        }
    }
    Ok(changed)
}

/// Let `owner` through the second step in `session`.
async fn pass(session: &Session, owner: Owner) -> laravel::Result<()> {
    challenge::clear(owner).await?;
    challenge::mark_passed(session, owner)?;
    ChallengePassed {
        user_type: owner.user_type,
        user_id: owner.user_id,
        factor: Factor::Passkey,
    }
    .dispatch()
    .await
}

/// Tell the listeners `owner`'s passkey was refused, and refuse it.
async fn failed<T>(owner: Owner) -> laravel::Result<T> {
    let Owner { user_type, user_id } = owner;
    ChallengeFailed { user_type, user_id }.dispatch().await?;
    Err(Error::PasskeyRejected.into())
}
