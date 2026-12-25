//! Remembered devices: a browser that passed the challenge with `.remember_device()` skips it for
//! `MFA_REMEMBER_DAYS`.

use laravel::cookie::Cookie;
use laravel::db::{self, values};
use laravel::http::Request;
use laravel::session::Session;
use laravel::time::{Dates as _, ToSpan as _};
use serde::{Deserialize, Serialize};

use crate::factors::crypto::{self, CODE_ALPHABET};
use crate::models::user::Owner;
use crate::{DeviceRemembered, HasMfa, MfaConfig, RememberedDevice, UserMfa};

/// The encrypted cookie that carries a remembered device's token.
const COOKIE: &str = "mfa_device";

/// Where [`remember`] leaves the token until [`store`] writes it down.
const PENDING: &str = "mfa.device";

/// A device the challenge remembered, waiting in the session for its row and cookie.
#[derive(Deserialize, Serialize)]
struct Pending {
    user_type: String,
    user_id: i64,
    token: String,
}

/// `owner`'s devices.
fn owned(owner: Owner) -> db::Builder<RememberedDevice> {
    RememberedDevice::query().filter(
        RememberedDevice::user_type.eq(owner.user_type)
            & RememberedDevice::user_id.eq(owner.user_id),
    )
}

/// `Some` when `request` comes from a browser `owner` remembered, which hasn't expired or been
/// forgotten, with its cookie to send again once a minute at most: the cookie is encrypted, so
/// that moves it to a new `APP_KEY` before the old one is retired.
pub(crate) async fn recognizes(
    request: &Request,
    owner: Owner,
) -> laravel::Result<Option<Option<Cookie>>> {
    if MfaConfig::current().remember_days == 0 {
        return Ok(None);
    }
    let Some(token) = request.cookie(COOKIE) else {
        return Ok(None);
    };
    let now = laravel::now().timestamp();
    // ponytail: one SELECT a request on a remembered device, so forgetting it signs the browser
    // out at once; keep the pass in the session and check less often if the reads matter.
    let Some(device) = owned(owner)
        .filter(
            RememberedDevice::token_hash.is_in(crypto::stored_digests(&token).await?)
                & RememberedDevice::expires_at.gt(now),
        )
        .first()
        .await?
    else {
        return Ok(None);
    };
    // `last_used_at` moves once a minute at most, so a browser's requests don't each write.
    if device
        .last_used_at
        .is_none_or(|at| now.as_second() - at.as_second() >= 60)
    {
        RememberedDevice::query()
            .filter(RememberedDevice::id.eq(device.id))
            .update_values(values! { last_used_at: now })
            .await?;
        let cookie = Cookie::new(COOKIE, token.to_string()).expires(device.expires_at);
        return Ok(Some(Some(cookie)));
    }
    Ok(Some(None))
}

/// Remember the browser of `session` for `owner`. The browser's name and IP are the request's,
/// so the token waits in the session for [`store`] on `RequireMfa`'s next response.
pub(crate) async fn remember(session: &Session, owner: Owner) -> laravel::Result<()> {
    if MfaConfig::current().remember_days == 0 {
        return Ok(());
    }
    let token = crypto::random_string(CODE_ALPHABET, 40)?;
    let Owner { user_type, user_id } = owner;
    let pending = Pending {
        user_type: user_type.to_owned(),
        user_id,
        token,
    };
    session.put(PENDING, pending);
    Ok(())
}

/// The cookie for the device [`remember`] left in the session of `request` for `owner`, once
/// its row is written and `DeviceRemembered` dispatched.
pub(crate) async fn store(request: &Request, owner: Owner) -> laravel::Result<Option<Cookie>> {
    let Owner { user_type, user_id } = owner;
    let Some(pending) = request.session()?.pull::<Pending>(PENDING) else {
        return Ok(None);
    };
    if pending.user_type != user_type || pending.user_id != user_id {
        return Ok(None);
    }
    let now = laravel::now();
    let expires_at = now
        .plus(MfaConfig::current().remember_days.days())
        .timestamp();
    let token_hash = crypto::digest(&pending.token)?;
    let name = browser(request.header("user-agent").unwrap_or_default());
    let ip = request.ip().to_string();
    db::transaction(async |_| {
        // Of the requests that carry the same session at once, one inserts the row and tells the
        // listeners.
        let inserted = db::table("mfa_remembered_devices")
            .insert_or_ignore(values! {
                user_type: user_type,
                user_id: user_id,
                token_hash: &token_hash,
                name: &name,
                ip: &ip,
                expires_at: expires_at,
                created_at: now.timestamp(),
            })
            .await?;
        if inserted == 1 {
            let device_id = RememberedDevice::query()
                .filter(RememberedDevice::token_hash.eq(&token_hash))
                .value(RememberedDevice::id)
                .await?
                .unwrap_or_default();
            DeviceRemembered {
                user_type,
                user_id,
                device_id,
            }
            .dispatch()
            .await?;
        }
        Ok(())
    })
    .await?;
    Ok(Some(Cookie::new(COOKIE, pending.token).expires(expires_at)))
}

/// A browser's name from its user agent, such as `Safari on macOS`.
fn browser(user_agent: &str) -> String {
    let find = |names: &[(&str, &'static str)]| {
        names
            .iter()
            .find(|(token, _)| user_agent.contains(token))
            .map(|&(_, name)| name)
    };
    let browser = find(&[
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("CriOS/", "Chrome"),
        ("Safari/", "Safari"),
    ])
    .unwrap_or("A browser");
    let system = find(&[
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Android", "Android"),
        ("Mac OS X", "macOS"),
        ("Windows", "Windows"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]);
    match system {
        Some(system) => format!("{browser} on {system}"),
        None => browser.to_owned(),
    }
}

impl<U: HasMfa> UserMfa<'_, U> {
    /// The browsers that skip the user's challenge, the newest first, for a page where they
    /// forget one.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// for device in user.mfa().devices().await? {
    ///     println!("{} from {}, until {}", device.name, device.ip, device.expires_at);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn devices(&self) -> laravel::Result<Vec<RememberedDevice>> {
        owned(self.owner())
            .filter(RememberedDevice::expires_at.gt(laravel::now().timestamp()))
            .latest(RememberedDevice::id)
            .get()
            .await
    }

    /// Forget the user's device `id`, so its browser is challenged on its next request. Another
    /// user's device is left alone.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa, id: i64) -> laravel::Result<()> {
    /// user.mfa().forget_device(id).await?;
    /// # Ok(()) }
    /// ```
    pub async fn forget_device(&self, id: i64) -> laravel::Result<()> {
        owned(self.owner())
            .filter(RememberedDevice::id.eq(id))
            .delete()
            .await?;
        Ok(())
    }

    /// Forget every device of the user, so each browser is challenged on its next request, as
    /// after a password change. Returns how many it forgot.
    ///
    /// ```no_run
    /// # async fn example(user: impl laravel_mfa::HasMfa) -> laravel::Result<()> {
    /// let signed_out = user.mfa().forget_devices().await?;
    /// # Ok(()) }
    /// ```
    pub async fn forget_devices(&self) -> laravel::Result<u64> {
        owned(self.owner()).delete().await
    }
}

#[cfg(test)]
mod tests {
    use super::browser;

    #[test]
    fn names_a_browser_from_its_user_agent() {
        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 \
                      (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like \
                    Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";
        let chrome_ios = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) \
                          AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 \
                          Safari/604.1";
        assert_eq!(browser(safari), "Safari on macOS");
        assert_eq!(browser(edge), "Edge on Windows");
        assert_eq!(browser(chrome_ios), "Chrome on iOS");
        assert_eq!(browser("curl/8.7.1"), "A browser");
    }
}
