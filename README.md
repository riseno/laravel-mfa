# laravel-mfa

Two-factor sign-in for [Laravel Rust](https://github.com/laravel/rust-framework): authenticator apps
with a QR code, recovery codes, email codes and passkeys. A middleware asks for the second step
after the password, and again before a risky page, and remembers the browsers users trust. Each
code works once and the attempt limit holds when many servers check codes at once. With the
`organization` feature, each laravel-organization organization can require it of its members.

Laravel Rust 0.6 added [two-factor authentication](https://github.com/laravel/rust/blob/v0.7.0/docs/two-factor-authentication.md)
of its own: authenticator apps and recovery codes, checked as the user signs in. Use it if that's all
you need. This package adds passkeys, email codes, remembered devices, step-up on a route and who
must have it, by role or organization. Use one or the other for a user: each keeps its own secrets.

## At a glance

```toml
laravel-mfa = { version = "0.5", features = ["passkeys"] }   # and "organization", for its policy
```

```rust,no_run
# use laravel::auth::{Auth, Authenticate};
# use laravel::routing::Router;
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# async fn dashboard() {}
# async fn delete_account() {}
// The user who signs in with a second step (src/models/user.rs)
impl HasMfa for User {}

# async fn example(providers: &mut laravel::foundation::Providers, route: &mut Router, user: User, auth: Auth<User>) -> laravel::Result<()> {
// Register the provider: admins must have MFA, after a grace period (src/app.rs)
providers.add(MfaServiceProvider::<User>::new().require(Requirement::roles(["admin"])));

// Ask for the second step, and again before a risky page (src/routes/web.rs)
route.get("/dashboard", dashboard).middleware((Authenticate, RequireMfa));
route.delete("/account", delete_account).middleware((Authenticate, RequireMfa::step_up()));

// Turn on an authenticator app: show the QR code, then confirm the app's first code
let setup = user.mfa().enable_totp().await?;             // setup.qr_svg(), setup.secret
user.mfa().confirm("123456").await?;
let codes = user.mfa().generate_recovery_codes().await?; // ["K7Q2M-9XAB4", ..], shown once

// The second step, on the challenge page after the password
Mfa::challenge(&auth, "123456").remember_device().await?;
# Ok(()) }
```

Every type, method, setting, route, event, table and message is in the [reference](docs/api.md).

## Contents

- [Install](#install)
- [Authenticator apps](#authenticator-apps)
- [Recovery codes](#recovery-codes)
- [Email codes](#email-codes)
- [Passkeys](#passkeys)
- [Require the second step](#require-the-second-step)
- [Remembered devices](#remembered-devices)
- [Who must have it](#who-must-have-it)
- [Tell the user](#tell-the-user)
- [Many servers at once](#many-servers-at-once)
- [Pruning](#pruning)
- [Ask whether the challenge passed](#ask-whether-the-challenge-passed)
- [Rotate the app key](#rotate-the-app-key)
- [Upgrade from 0.3](#upgrade-from-03)
- [Test your app](#test-your-app)
- [Not supported yet](#not-supported-yet)
- [Testing the crate](#testing-the-crate)

## Install

```toml
[dependencies]
laravel-mfa = "0.5"
# laravel-mfa = { version = "0.5", features = ["passkeys", "organization"] }
```

laravel-mfa 0.5 is for Laravel Rust 0.7; 0.4 and 0.3 are for Laravel Rust 0.5, 0.2 for Laravel Rust 0.4
and 0.1 for Laravel Rust 0.3.
Laravel Rust 0.4 gives the remember-me cookie no expiry date, so a user who signed in with it signs
in again once their session expires; the package's own remembered devices are unaffected.

```rust,no_run
# use laravel::Application;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl laravel_mfa::HasMfa for User {}
// src/app.rs
Application::configure().with_providers(|providers| {
    providers.add(laravel_mfa::MfaServiceProvider::<User>::new());
});
```

```rust,no_run
// src/models/user.rs: the user who signs in with a second step, as Cashier's Billable is
use laravel::auth::{Authenticatable, RememberToken};
use laravel::hash::PasswordHash;
use laravel::model::model;
use laravel_mfa::HasMfa;

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: u64,
    pub email: String,
    pub role: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

impl HasMfa for User {}
```

Then `cargo run -- migrate`: the package keeps eight tables, `mfa_factors`, `mfa_recovery_codes`,
`mfa_used_codes`, `mfa_email_codes`, `mfa_passkeys`, `mfa_remembered_devices`,
`mfa_requirements` and `mfa_previous_keys`. It needs Laravel Rust 0.7 with a database (SQLite, PostgreSQL or MySQL),
sessions (the `web` route group has them), a cache store every server shares in production, and
the scheduler's cron entry, as `mfa:prune` runs on a schedule the package registers itself:

```text
* * * * * cd /path/to/your-app && ./your-app schedule:run >> /dev/null 2>&1
```

- **The user**: `mfa_email()` is where email codes and notices go, the `email` column unless you
  override it, and `mfa_roles()` is what a role requirement checks, the `role` column, a string or
  an array. The key is a `u64` or `i64`.
- **More than one kind of user**: every row carries the model's morph name (`user`, `operator`)
  beside the key, so two user models in one database, such as customers and an admin app's
  operators, share no secret, code, device or requirement, whatever their IDs. Renaming the struct
  renames the morph and leaves its rows behind: keep the old name with `#[model(morph = "..")]`.
  The provider's `U` is the one `RequireMfa`, the mails and `mfa:prune` are about.
- **`user.mfa()`** holds everything about one user's factors. `Mfa::for_(&user)` is the same, for
  code that reads better from the facade; `Mfa`'s other calls are about the signed-in request and
  take the `Auth<User>` extractor.
- **Settings** are `MFA_*` variables, listed in the [reference](docs/api.md#settings), or
  `MfaConfig` in code. Boot refuses one out of range, with an error that names it.

## Authenticator apps

```rust,no_run
use laravel::prelude::*;
use laravel::validation::InvalidInput;
use laravel::view::{Html, View};
use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}

/// The QR code to scan, and the secret to type in instead.
pub async fn enable_totp(Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    let setup = user.mfa().enable_totp().await?;
    Ok(view("two-factor.totp", data! { secret => setup.secret.clone() })
        .with_html("qr", Html::raw(setup.qr_svg())))
}

#[laravel::input]
#[validate(authenticated)]
pub struct Confirm {
    #[validate(required)]
    code: String,
}

/// The app's first code turns it on.
pub async fn confirm(
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<Confirm>,
) -> laravel::Result<Redirect> {
    user.mfa().confirm(&form.code).await.map_err(form_error)?;
    Ok(Redirect::back().with("status", "Two-factor sign-in is on."))
}

/// A wrong or expired code, or too many, as the form's error under `code`; anything else as it is.
fn form_error(error: laravel::Error) -> laravel::Error {
    match laravel_mfa::Error::from_laravel(&error) {
        Some(refusal)
            if error.is_invalid_code() || error.is_expired_code() || error.is_too_many_attempts() =>
        {
            InvalidInput::new().with("code", refusal.message()).into()
        }
        _ => error,
    }
}
```

- `enable_totp()` makes a pending factor with a new secret, encrypted with the app key; calling it
  again replaces it, and once the app is confirmed it's `AlreadyEnabled`. `setup.url` is the
  `otpauth://` URL the QR code holds, and `MFA_ISSUER` the name the app shows beside the code.
- `confirm(code)` turns on the pending factor the code is for, an app's or an email code's,
  dispatches `FactorEnabled`. The first factor a user confirms counts as passing the challenge in
  this session; another one doesn't, as it proves nothing about the factor they had. A code works
  once, within `MFA_TOTP_WINDOW` 30-second steps of now.
- **Errors**: a wrong code is `InvalidCode`, an email code past `MFA_EMAIL_CODE_MINUTES`
  `ExpiredCode`, and `MFA_MAX_ATTEMPTS` wrong codes a minute, or `MFA_MAX_DAILY_ATTEMPTS` a day,
  `TooManyAttempts`. With `?` in a handler each is a response,
  `{"message": "That code isn't right. Try again.", "error": "invalid_code"}` with a 422 to a JSON
  request; `form_error` puts the three a user can fix under the form's field instead.
  `error.message()` is the sentence for the user, and `error.is_invalid_code()` and the others on
  `laravel::Error` test for them.
- **Guessing**: the day's limit is what holds off someone who has the password. With the defaults,
  their 100 tries a day pass about 4 times in 10,000, where the minute's limit alone would let
  7,200 through, about 3 times in 100. The [reference](docs/api.md#the-challenge) has the sums.
- `user.mfa().disable(Factor::Totp)` turns it off, and `factors()` lists what's on.

## Recovery codes

```rust,no_run
# use laravel::prelude::*;
# use laravel::view::View;
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
/// Ten new codes to write down: the old ones stop working.
pub async fn recovery_codes(Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    let codes = user.mfa().generate_recovery_codes().await?;
    Ok(view("two-factor.recovery-codes", data! { codes }))
}
```

- Ten codes such as `K7Q2M-9XAB4`, from an alphabet without look-alikes, kept as HMACs, so they're
  shown once. Generating them replaces the set and dispatches `RecoveryCodesGenerated`.
- Each works once, typed into the challenge's one field: a code with a dash is a recovery code.
  Using one dispatches `RecoveryCodeUsed` with how many are `left`, and `recovery_codes_left()`
  says so too, for a nudge to make new ones.
- They're a way back in, not a factor: with only them, `enabled()` is false.
  `disable(Factor::RecoveryCode)` deletes them. Turning off the last factor deletes them too, and
  forgets every remembered device, so neither gets around the next factor turned on.

## Email codes

```rust,no_run
# use laravel::auth::Auth;
# use laravel::prelude::*;
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# fn form_error(error: laravel::Error) -> laravel::Error { error }
/// Mail the user a code, which they confirm() as an app's, with the form above.
pub async fn enable_email(Authenticated(user): Authenticated<User>) -> laravel::Result<Redirect> {
    user.mfa().enable_email().await.map_err(form_error)?;
    Ok(Redirect::back().with("status", "We emailed you a code."))
}

/// A new code at the challenge, when the user asks for one.
pub async fn send_code(auth: Auth<User>) -> laravel::Result<Redirect> {
    Mfa::send_email_code(&auth).await.map_err(form_error)?;
    Ok(Redirect::back().with("status", "We emailed you a code."))
}
```

- A code is six digits, mailed as `EmailCodeMail` ("Your sign-in code is 123456"), and works for
  `MFA_EMAIL_CODE_MINUTES`, once. A new one replaces the last, so only the newest works, and
  `enable_email` and `send_email_code` share one count of `MFA_MAX_ATTEMPTS` mails a minute.
- The mail goes in the background, so the request doesn't wait for the mail provider, and one that
  fails is reported. Inside a transaction, it waits for the commit.
- The challenge tries a six-digit code against the user's app, then their email code, so the form
  keeps its one field.
- A user with no address gets `Invalid`, naming `mfa_email`.
- To change the mail, copy the package's `resources/views/mail/email-code.html` to your
  `resources/views/vendor/mfa/mail/`.

## Passkeys

```toml
laravel-mfa = { version = "0.2", features = ["passkeys"] }
```

```rust,no_run
# #[cfg(feature = "passkeys")]
# mod example {
# use laravel::auth::Auth;
# use laravel::prelude::*;
# use laravel_mfa::prelude::*;
# use serde_json::Value;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# mod dashboard { pub async fn show() {} }
/// For navigator.credentials.create() in the browser.
pub async fn passkey_options(Authenticated(user): Authenticated<User>) -> laravel::Result<Json<Value>> {
    Ok(Json(user.mfa().passkey_options().await?))
}

#[laravel::input]
pub struct NewPasskey {
    name: String,
    credential: Value,
}

/// What the browser made, under the name the user gave it.
pub async fn add_passkey(
    Authenticated(user): Authenticated<User>,
    Json(form): Json<NewPasskey>,
) -> laravel::Result<Json<Passkey>> {
    Ok(Json(user.mfa().add_passkey(&form.name, form.credential).await?))
}

/// The second step with a passkey, answering Mfa::challenge_options(&auth).
pub async fn challenge_passkey(auth: Auth<User>, Json(credential): Json<Value>) -> laravel::Result<Redirect> {
    Mfa::challenge_passkey(&auth, credential).await?;
    Ok(Redirect::intended(dashboard::show, ()))
}

/// Both steps at once, answering Mfa::login_options(), as passkey autofill on the login page does.
pub async fn login(auth: Auth<User>, Json(credential): Json<Value>) -> laravel::Result<Redirect> {
    Mfa::login(&auth, credential).await?;
    Ok(Redirect::intended(dashboard::show, ()))
}
# pub fn routes(route: &mut laravel::routing::Router) {
#     route.get("/settings/two-factor/passkeys/options", passkey_options);
#     route.post("/settings/two-factor/passkeys", add_passkey);
#     route.post("/two-factor-challenge/passkey", challenge_passkey);
#     route.post("/login/passkey", login);
# }
# }
```

- **The origin and RP ID**: a browser answers only the site a passkey was made for, its relying
  party. `MFA_PASSKEY_ORIGIN` is the origin the answer must come from, `APP_URL` unless set, and
  `MFA_PASSKEY_RP_ID` the relying party, the origin's host unless set. Set the RP ID to a parent
  domain, such as `example.com` for `app.example.com`, to share passkeys across subdomains. Boot
  refuses an origin that isn't a URL, or an RP ID that isn't its host or a parent of it, with an
  error that names the setting. Passkeys made under one RP ID don't work under another.
- The options and the answer are two requests, with the state between them in the session, so
  these routes go in the `web` group.
- The first passkey turns the factor on and dispatches `FactorEnabled`, and removing the last with
  `remove_passkey(id)` turns it off, with `FactorDisabled`. `passkeys()` lists them, oldest first.
- `Mfa::login` signs the user in and counts as the second step too, as it asks the authenticator to
  verify the user. A passkey that doesn't verify is `PasskeyRejected`, and counts toward
  the attempt limits.
- The feature brings in webauthn-rs, which is MPL-2.0.

## Require the second step

```rust,no_run
// src/routes/web.rs
use laravel::auth::Authenticate;
use laravel::routing::Router;
use laravel_mfa::RequireMfa;
# mod two_factor { pub async fn challenge() {} pub async fn pass() {} pub async fn settings() {} pub async fn enable_totp() {} pub async fn confirm() {} }
# mod dashboard { pub async fn show() {} }
# mod account { pub async fn destroy() {} }

pub fn routes(route: &mut Router) {
    // The challenge, for a user who signed in with a password
    route.middleware(Authenticate).group(|route| {
        route.get("/two-factor-challenge", two_factor::challenge);
        route.post("/two-factor-challenge", two_factor::pass);
    });
    // The setup page: a recent challenge for a user with a factor, open to one without
    route.middleware((Authenticate, RequireMfa::setup())).group(|route| {
        route.get("/settings/two-factor", two_factor::settings);
        route.post("/settings/two-factor/totp", two_factor::enable_totp);
        route.post("/settings/two-factor/confirm", two_factor::confirm);
    });
    // The app, and a page that asks again
    route.middleware((Authenticate, RequireMfa)).group(|route| {
        route.get("/dashboard", dashboard::show);
        route.delete("/account", account::destroy).middleware(RequireMfa::step_up());
    });
}
```

```rust,no_run
# use laravel::auth::Auth;
# use laravel::prelude::*;
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# fn form_error(error: laravel::Error) -> laravel::Error { error }
# mod dashboard { pub async fn show() {} }
#[laravel::input]
#[validate(authenticated)]
pub struct Challenge {
    #[validate(required)]
    code: String,
    #[serde(default)]
    remember: bool,
}

/// An app, email or recovery code, and "remember this browser" to skip it here next time.
pub async fn pass(auth: Auth<User>, Valid(form): Valid<Challenge>) -> laravel::Result<Redirect> {
    let challenge = Mfa::challenge(&auth, &form.code);
    let passed = if form.remember { challenge.remember_device().await } else { challenge.await };
    passed.map_err(form_error)?;
    Ok(Redirect::intended(dashboard::show, ()))
}
```

- **`RequireMfa`** lets a request through when its user passed the challenge in this session or is
  on a remembered device. A user with a factor otherwise goes to the challenge page, with the page
  they asked for kept for `Redirect::intended`. A user without one goes through, until the
  requirement applies to them and their grace is over: then to the setup page. A JSON request gets
  a 403 with `challenge_required` or `enrollment_required` instead. Put it after `Authenticate`, as
  a guest gets a 401.
- **`RequireMfa::step_up()`** asks again unless the challenge was passed within
  `MFA_STEP_UP_MINUTES`, as Laravel's `password.confirm` does, on a remembered device too
  (`step_up_required`). It sends a user with no factor to the setup page.
- **`RequireMfa::setup()`** goes on every route that changes a user's factors: setting one up,
  confirming it, passkeys, recovery codes, turning one off, the remembered devices. A user with a
  factor needs the challenge passed within `MFA_STEP_UP_MINUTES` there, and a remembered device
  doesn't count, so a stolen password can't add a factor of its own or take theirs away; a user with none
  goes through to enroll their first. `RequireMfa` or `step_up()` there would send a user who must
  enroll round and round, and `Authenticate` alone would let the password change the factors.
- **`Mfa::challenge`** works out which factor the code is for. Passing it regenerates the session's
  ID and dispatches `ChallengePassed`; a wrong code is `InvalidCode` and dispatches
  `ChallengeFailed`, and a user with no factor gets `NotEnabled`.
- **The pages** are `/two-factor-challenge` and `/settings/two-factor`, or the provider's
  `.challenge_page(..)` and `.setup_page(..)`. They're the app's to write, as is the login: sign the
  user in with `auth.login(..)` as before, and `RequireMfa` takes it from there.

## Remembered devices

```rust,no_run
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# async fn example(user: User) -> laravel::Result<()> {
// Mfa::challenge(&auth, code).remember_device() remembers the browser
for device in user.mfa().devices().await? {
    println!("{} from {}, last used {:?}", device.name, device.ip, device.last_used_at);
}
user.mfa().forget_device(7).await?; // back to the challenge on that one
user.mfa().forget_devices().await?; // and on every one, as after a password change
# Ok(()) }
```

- A remembered browser skips `RequireMfa`'s challenge for `MFA_REMEMBER_DAYS`; `0` turns
  remembering off. It never skips `step_up()`.
- It's a random token in an encrypted `mfa_device` cookie, kept as an HMAC with the user, the
  browser's name (`Safari on macOS`), its IP and when it expires. The cookie goes out with the next
  response through `RequireMfa` or `step_up()`, which dispatches `DeviceRemembered`.
- `devices()` lists the ones that haven't expired, newest first, and `mfa:prune` deletes the rest.

## Who must have it

```rust,no_run
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# fn example(providers: &mut laravel::foundation::Providers) {
providers.add(MfaServiceProvider::<User>::new().require(Requirement::Everyone));
// or Requirement::roles(["admin", "billing"]): users whose mfa_roles() has one of them
# }
```

- `Requirement::None`, the default, requires it of nobody: anyone may turn it on, and `RequireMfa`
  challenges those who have.
- **The grace**: once the requirement applies to a user, they may go on without MFA for
  `MFA_GRACE_DAYS`, and then `RequireMfa` sends them to the setup page. It starts the first time any
  server sees the requirement apply, recorded in `mfa_requirements`, so it starts once.
- An app with a rule of its own leaves it `None` and sends users to the setup page itself.

With the `organization` feature, each organization says whether its members must have it:

```toml
laravel-mfa = { version = "0.5", features = ["organization"] }
laravel-organization = "0.6"
```

```rust,no_run
# #[cfg(feature = "organization")]
# mod example {
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl laravel_mfa::HasMfa for User {}
use laravel_mfa::prelude::*;
use laravel_organization::OrganizationServiceProvider;
use laravel_organization::prelude::*;

impl HasOrganizations for User {}

# async fn example(providers: &mut laravel::foundation::Providers, mut acme: Organization) -> laravel::Result<()> {
providers.add(OrganizationServiceProvider::<User>::new());
providers.add(MfaServiceProvider::<User>::new().require(Requirement::Organizations));

// Acme's members must have MFA, after the grace
acme.settings_mut().set("mfa.required", true).await?;

// RequireMfa after IdentifyOrganization, which finds the current organization
// route.middleware((Authenticate, IdentifyOrganization, RequireMfa)).group(..)
# Ok(()) }
# }
```

- `Requirement::Organizations` applies to the members of an organization whose `mfa.required`
  setting is `true`, in a request where it's the current organization, and to nobody else. A
  request without `IdentifyOrganization` has no current organization, so put it before `RequireMfa`
  on every group `RequireMfa` should hold for the members. [laravel-organization's README](https://github.com/riseno/laravel-organization)
  says how to set it up; `ORGANIZATION_PROJECTS=false` turns its projects off if you don't use them.
- The grace is per user and organization: joining a second organization that requires it starts
  another.
- `mfa:prune` deletes a `mfa_requirements` row only once its user or organization is gone:
  deleting any other would start that user's grace again.

## Tell the user

```rust,no_run
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# fn example(providers: &mut laravel::foundation::Providers) {
providers.add(MfaServiceProvider::<User>::new().notify());
# }
```

- `.notify()` mails "Two-factor sign-in was turned on" for each `FactorEnabled` and "A recovery
  code was used to sign in" for each `RecoveryCodeUsed`, to `mfa_email()`, once the change commits.
  They're sent in the background, so the request doesn't wait for the mail provider, and one that
  fails is reported.
- Email codes are mailed with or without `.notify()`.
- To change the mails, copy the package's `resources/views/mail/factor-enabled.html` and
  `recovery-code-used.html` to your `resources/views/vendor/mfa/mail/`.
- For anything else, listen for the events, each with the `user_type` and `user_id`: `FactorEnabled`,
  `FactorDisabled`, `RecoveryCodesGenerated`, `RecoveryCodeUsed`, `ChallengePassed`,
  `ChallengeFailed` and `DeviceRemembered`. Those that write are dispatched inside the transaction,
  so a listener hears them once it commits.

## Many servers at once

```rust,no_run
# use laravel::auth::Auth;
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}
# async fn example(auth: Auth<User>) {
// Two servers get the same code at once: one passes, the other gets InvalidCode
let (first, second) = tokio::join!(Mfa::challenge(&auth, "123456"), Mfa::challenge(&auth, "123456"));
# }
```

- **A shared cache store**: attempts are counted in the cache, so set `CACHE_STORE` to `redis` or
  `database`. Boot refuses the `memory` store in production. Sessions, which hold the challenge's
  state, need a driver every server reads too: `database`, `redis` or `cookie`.
- A TOTP or email code is spent by an insert into `mfa_used_codes`, whose unique index lets one
  server in. A recovery code is spent, and a factor turned on, by a conditional `UPDATE`, so
  `FactorEnabled` goes out once. A passkey's sign counter moves by compare-and-set, so a cloned
  authenticator's replay is refused.
- **MySQL with the `database` cache store**: Laravel Rust's `DatabaseStore::add` (0.3 to 0.7) can
  deadlock on MySQL when requests race on a user's expired attempt counter, and the request that
  loses fails with a 500. It fails closed: the code it carried is never checked. Redis doesn't
  have it.
- `tests/distributed.rs` runs ten servers on one user at once, on SQLite, PostgreSQL and MySQL:
  each code passes on one server once, and the attempt limit counts the tries of all ten together.
- The snippet is what two servers do. Your app's `cargo test` runs each test in one transaction
  that's never committed, so requests at once take turns there: race servers on a real database to
  see it, as `tests/distributed.rs` does.

## Pruning

```text
cargo run -- mfa:prune
```

- The provider schedules it daily, so the cron entry from [Install](#install) runs it, and
  `cargo run -- schedule:work` runs the schedule locally.
- It deletes used TOTP codes once their window has passed, used email codes after
  `MFA_EMAIL_CODE_MINUTES`, used passkey challenges after `SESSION_LIFETIME`, and email codes and
  remembered devices that have expired: "Pruned 12 used codes, 3 email codes, 1 remembered devices
  and 2 requirements."
- It deletes the `mfa_requirements` rows of the provider's users that are no longer in their
  table (a soft-deleted user is still there), and, with `Requirement::Organizations`, of
  organizations that were purged. It keeps the others, as each is when a grace started, and used
  recovery codes, which go when the user generates new ones.

## Ask whether the challenge passed

`RequireMfa` is how a route asks for the second step. A handler that must decide for itself, such
as one that accepts an invitation for a signed-in user, asks `Mfa::passed`:

```rust,no_run
# use laravel::http::Request;
# use laravel_mfa::prelude::*;
# async fn example<U: HasMfa>(request: Request, user: U) -> laravel::Result<()> {
if user.mfa().enabled().await? && !Mfa::passed(&request).await? {
    // refuse, or send them to the challenge
}
# Ok(()) }
```

It's `true` when the signed-in user passed the challenge in this session or is on a remembered
device, and `false` for a guest or a user who passed none.

## Rotate the app key

Set the new `APP_KEY`, move the old one to `APP_PREVIOUS_KEYS`, deploy, and then:

```text
cargo run -- mfa:rekey
```

It encrypts the TOTP secrets and looks the passkeys up under the new key. Only the HMACs of the
recovery codes and device tokens are stored, which no other key can be worked out from, so it
keeps the old key in `mfa_previous_keys`, encrypted under the new one, and they're looked up with
it too. Then `APP_PREVIOUS_KEYS` can go:

- **Run it at every rotation**, before removing the old key: what was kept at the last one is
  encrypted under the key you're about to retire.
- **Remembered devices** also need their cookie, which is encrypted: `RequireMfa` sends a
  remembered browser's again as it visits, so keep the old key a while. A browser that didn't
  visit in between is asked for a code once more.
- **Two applications on one database** each run it. It leaves the rows its keys can't read.
- A kept key only finds recovery codes and device tokens. It encrypts no session or cookie again.

## Upgrade from 0.3

0.4 keys every row by the user's type as well as their ID.

1. `cargo run -- migrate` adds `user_type` to the tables. The rows you have get the morph name of
   the provider's model, `user` for `MfaServiceProvider<User>`, so nothing is lost. Run it from
   the application whose users those rows are.
2. **If two user models already share the tables**, because one's IDs start high so they never
   meet, move the other's rows to its own type in a migration of yours, on all seven tables:

   ```text
   UPDATE mfa_factors SET user_type = 'operator' WHERE user_id >= 1000000000000;
   ```

3. Users pass the challenge once more: a session from 0.3 names no type.
4. In code: `UsedCode::spend` takes the user's type first, the models and events have a
   `user_type`, and a query of your own on a model filters by it, as in
   `RecoveryCode::user_type.eq(User::META.morph) & RecoveryCode::user_id.eq(id)`.
5. From now on, run `mfa:rekey` when you [rotate the app key](#rotate-the-app-key). If you rotated
   before upgrading and `APP_PREVIOUS_KEYS` still has the old key, run it now.

## Test your app

```rust,no_run
use laravel::testing::prelude::*;
use laravel_mfa::testing;
# use laravel_mfa::prelude::*;
# #[laravel::model::model] #[derive(laravel::auth::Authenticatable)] pub struct User { pub id: u64, pub email: String, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
# impl HasMfa for User {}

# async fn example(app: laravel::Application, user: User) {
let mfa = testing::fake(); // every factor takes "000000"
app.post("/two-factor-challenge")
    .acting_as(&user)
    .json(serde_json::json!({ "code": "000000" }))
    .await
    .assert_redirect_to("/dashboard");
mfa.assert_challenge_passed(&user);

// Or start through the second step
app.get("/dashboard")
    .acting_as(&user)
    .with_session(testing::pass_challenge(&user))
    .await
    .assert_ok();
# }
```

- `fake()` makes every factor take `"000000"`, at the challenge and when confirming, in the app it's
  called in: a `#[laravel::test]` test's. Outside one, call it in the app with
  `app.scope(async || testing::fake()).await`. The real codes still work and the mails are still
  sent, so `laravel::mail::fake()` sees them. It refuses to run where `APP_ENV` is production.
- `assert_challenge_passed(&user)` sees the user pass the challenge, with any code, and
  `assert_email_code_sent(&user)` a code mailed to them. The first listens for `ChallengePassed`,
  so under `laravel::event::fake()` assert the event instead.
- `pass_challenge(&user)` is a session through the second step, for `.with_session(..)`.
- The package reads `laravel::now()`, so `app.travel(..)` moves the grace, the step-up window and
  the codes' expiry.

A test answers passkey options with the software passkey of
[webauthn-authenticator-rs](https://crates.io/crates/webauthn-authenticator-rs), as the package's
own tests do. Adding one and the second step take its answers as they are. Passwordless sign-in
takes two patches, as it keeps no discoverable credentials and returns no user handle:

```toml
[dev-dependencies]
webauthn-authenticator-rs = { version = "0.6", features = ["softpasskey"] }
```

```rust,no_run
use serde_json::{Value, json};
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::prelude::Url;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

# fn example(registration: Value, login: Value) {
let origin = Url::parse("http://localhost").unwrap(); // MFA_PASSKEY_ORIGIN, APP_URL unless set
let mut key = SoftPasskey::new(true); // true: it says it verified the user, as Mfa::login asks
let made = key
    .do_registration(origin.clone(), serde_json::from_value(registration.clone()).unwrap())
    .unwrap();
// post `made` to add_passkey

// Passwordless: name the credential in Mfa::login_options()'s JSON
let mut options = login;
options["publicKey"]["allowCredentials"] = json!([{ "type": "public-key", "id": made.id }]);
let answer = key.do_authentication(origin, serde_json::from_value(options).unwrap()).unwrap();
// and give the answer the user handle from passkey_options()'s JSON
let mut answer = serde_json::to_value(answer).unwrap();
answer["response"]["userHandle"] = registration["publicKey"]["user"]["id"].clone();
// post `answer` to the login route
# }
```

## Not supported yet

- SMS codes, and a WorkOS bridge.
- Several authenticator apps per user: one app each; passkeys are the way to have several devices.

## Testing the crate

`cargo test --all-features --features laravel/database-sqlite` runs everything on SQLite.
[docs/api.md](docs/api.md#testing-the-crate) says how to run it on PostgreSQL and MySQL, as CI
does.

## License

MIT
