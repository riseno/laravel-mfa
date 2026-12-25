# Reference

Every type, method, setting, route, event, table and message in laravel-mfa. The
[README](../README.md) shows them in use, a task at a time.

## Contents

- [On one screen](#on-one-screen)
- [Concepts](#concepts)
- [Names, and why](#names-and-why)
- [Setup](#setup)
- [Settings](#settings)
- [Routes](#routes)
- [Read and manage](#read-and-manage)
- [TOTP and recovery codes](#totp-and-recovery-codes)
- [Email codes](#email-codes)
- [Passkeys](#passkeys)
- [The challenge](#the-challenge)
- [The middleware](#the-middleware)
- [Who must have it](#who-must-have-it)
- [Remembered devices](#remembered-devices)
- [Events](#events)
- [Mail](#mail)
- [Errors](#errors)
- [Tables and models](#tables-and-models)
- [mfa:prune](#mfaprune)
- [mfa:rekey](#mfarekey)
- [Testing your app](#testing-your-app)
- [Exact and race-free](#exact-and-race-free)
- [Not in the API, on purpose](#not-in-the-api-on-purpose)
- [Testing the crate](#testing-the-crate)

## On one screen

```rust,ignore
use laravel_mfa::prelude::*;

// Setup: src/app.rs, src/models/user.rs and src/routes.rs
providers.add(
    MfaServiceProvider::<User>::new()
        .require(Requirement::roles(["admin"]))         // or Everyone, Organizations; default: nobody
        .challenge_page("/two-factor-challenge")       // where RequireMfa sends a user to pass
        .setup_page("/settings/two-factor")            // where it sends one who must enroll
        .notify(),                                     // mail the user when their sign-in changes
);
impl HasMfa for User {}                                 // reads `email` and `role`; override either
route.middleware((Authenticate, RequireMfa)).group(|route| ..);           // through the second step
route.middleware((Authenticate, RequireMfa::step_up())).group(|route| ..); // within MFA_STEP_UP_MINUTES
route.middleware((Authenticate, RequireMfa::setup())).group(|route| ..);   // the setup pages

// Enroll
let setup = user.mfa().enable_totp().await?;            // TotpSetup: secret, url, qr_svg()
user.mfa().confirm("123456").await?;                    // Err(InvalidCode) when it's wrong
let codes = user.mfa().generate_recovery_codes().await?; // ["K7Q2M-9XAB4", ..], shown once
user.mfa().enable_email().await?;                       // mails a code; confirm() it the same way
let options = user.mfa().passkey_options().await?;      // feature `passkeys`: for navigator.credentials.create()
user.mfa().add_passkey("MacBook", credential).await?;   // the browser's answer

// The second step, after the password
Mfa::send_email_code(&auth).await?;                     // when the user asks for one
Mfa::challenge(&auth, &form.code).await?;               // a TOTP, email or recovery code
Mfa::challenge(&auth, &form.code).remember_device().await?; // and skip it here for MFA_REMEMBER_DAYS
Mfa::challenge_passkey(&auth, credential).await?;       // or a passkey, after Mfa::challenge_options(&auth)

// Passwordless
let options = Mfa::login_options().await?;              // any of the site's passkeys
let user = Mfa::login(&auth, credential).await?;        // signed in and through the second step

// Read and manage
user.mfa().enabled().await?;                            // true once a factor is confirmed
user.mfa().factors().await?;                            // [Factor::Totp, Factor::Passkey]
user.mfa().recovery_codes_left().await?;                // 7
user.mfa().disable(Factor::Totp).await?;
user.mfa().devices().await?;                            // Vec<RememberedDevice>; forget_devices() forgets them

// Tests
let mfa = laravel_mfa::testing::fake();                 // every code is "000000"
mfa.assert_challenge_passed(&user);
```

Every async call returns `laravel::Result`, and the package's refusals are an [`Error`](#errors)
inside it.

## Concepts

| Concept | What it is |
| --- | --- |
| `HasMfa` | A trait for the user model, as Cashier's `Billable`; `user.mfa()` is its entry point |
| `UserMfa` | One user's factors: enable, confirm, disable, recovery codes, passkeys, devices |
| `Mfa` | The facade for the signed-in request: `challenge`, `send_email_code`, `challenge_passkey`, `login`; `Mfa::for_(&user)` is `user.mfa()` |
| `Factor` | `Totp`, `RecoveryCode`, `Email`, `Passkey`, stored in snake case |
| `Requirement` | Who must have MFA: `None` (default), `Everyone`, `Roles(..)`, `Organizations` |
| `RequireMfa`, `RequireStepUp`, `ProtectSetup` | The middleware: the challenge for a user with MFA, the setup page for one who must enroll; `RequireMfa::step_up()` for a recent challenge; `RequireMfa::setup()` for the pages that change factors |
| `MfaFactor`, `RecoveryCode`, `UsedCode`, `EmailCode`, `Passkey`, `RememberedDevice`, `MfaRequirement` | The models, one per table |
| `MfaConfig` | The settings, from `MFA_*` variables |
| Events | `FactorEnabled`, `FactorDisabled`, `RecoveryCodesGenerated`, `RecoveryCodeUsed`, `ChallengePassed`, `ChallengeFailed`, `DeviceRemembered` |
| Mail | `EmailCodeMail`, `FactorEnabledMail`, `RecoveryCodeUsedMail` |

`use laravel_mfa::prelude::*;` brings in `HasMfa`, `Mfa`, `Factor`, `Requirement`, the provider,
the middleware, `TotpSetup`, `RememberedDevice`, `Passkey` (feature `passkeys`), the mails, `Error`
and `MfaError`.

## Names, and why

- **`user.mfa()`**, as Cashier's `user.subscription()`: everything about one user's factors hangs
  off it. `Mfa::for_(&user)` is the same thing for code that reads better from the facade; `for`
  is a keyword, so the method is `for_`, as laravel-rewards has it.
- **`Mfa::challenge(&auth, code)`**: the second step is about the signed-in request, so it takes
  the `Auth<User>` extractor, not a user. It works out which factor the code is for: a code with a
  dash is a recovery code, and any other is tried against each confirmed factor. One call, so the
  challenge form has one field.
- **`confirm(code)`**, not `confirm_totp`: a factor is pending until its first code comes back,
  and a user has one pending at a time in practice. Fortify's word.
- **`remember_device()`** on the challenge, not a separate call: the user ticks a box on the same
  form.
- **`step_up()`** on the middleware, as Laravel's `password.confirm`: the same challenge passed
  again, within a window.
- **`setup()`** on the middleware, for the setup pages: `step_up()` for a user with a factor, and
  open to one without, who would otherwise be sent to the page they're on.
- **`Mfa::passed(&request)`** takes the request, as the second step is the request's: its session
  and its device cookie.
- **`user_type`** is the model's morph name, `Model::META.morph`, what Laravel's polymorphic
  `*_type` columns hold.
- **`Requirement`**, not a callback: three policies and `None`. An app with its own rule leaves it
  `None` and sends users to the setup page itself.

## Setup

```rust,ignore
MfaServiceProvider::<U: HasMfa>::new() -> Self
    .require(Requirement) -> Self             // default Requirement::None
    .challenge_page(impl Into<String>) -> Self // default "/two-factor-challenge"
    .setup_page(impl Into<String>) -> Self     // default "/settings/two-factor"
    .notify() -> Self                          // FactorEnabledMail and RecoveryCodeUsedMail

pub trait HasMfa: Model<Key: UserKey> + Authenticatable + Serialize {
    fn mfa(&self) -> UserMfa<'_, Self>;
    fn mfa_email(&self) -> Option<String>;    // default: the `email` column
    fn mfa_roles(&self) -> Vec<String>;       // default: the `role` column, a string or an array
}
UserKey                                       // sealed: u64 or i64

Requirement::{None, Everyone, Roles(Vec<String>), Organizations} // Organizations: feature `organization`
Requirement::roles(["admin", "billing"]) -> Requirement
RequireMfa                                    // middleware
RequireMfa::step_up() -> RequireStepUp        // middleware
RequireMfa::setup() -> ProtectSetup           // middleware, for the setup pages
```

The provider registers the `mfa_*` migrations, the `mfa::` mail views, the `mfa:prune` command
and its daily schedule. It renders the package's refusals:

- A browser stopped by `ChallengeRequired` or `StepUpRequired` is redirected to the challenge page,
  and by `EnrollmentRequired` to the setup page. A `GET`'s URL is kept in the session as
  `url.intended`, so `Redirect::intended` takes the user back.
- A request that expects JSON gets the status and the [JSON body](#errors) instead.
- The developer's message goes to the log at `debug`.

Boot fails, with an error that names what to fix, for an `MFA_*` number out of range, a challenge
or setup page that isn't a path on the site (it must start with one `/`), a passkey origin or RP
ID that isn't one, and, in production, a default cache store that's `memory`.

## Settings

`MfaConfig`, read from the environment when the application starts, or set in code with
`config.section_mut::<MfaConfig>()`.

| Variable | Default | Range | What it sets |
| --- | --- | --- | --- |
| `MFA_ISSUER` | the app's name | | The name authenticator apps show beside the code |
| `MFA_TOTP_WINDOW` | `1` | 0–10 | How many 30-second steps before and after now a TOTP code may be from |
| `MFA_EMAIL_CODE_MINUTES` | `10` | 1–1440 | How long an email code works |
| `MFA_MAX_ATTEMPTS` | `5` | 1–1000 | Wrong codes a user may try a minute, across servers |
| `MFA_MAX_DAILY_ATTEMPTS` | `100` | 1–100000 | Wrong codes a user may try a day, across servers |
| `MFA_GRACE_DAYS` | `7` | 0–3650 | How long a user who must have MFA may sign in without it |
| `MFA_REMEMBER_DAYS` | `30` | 0–3650 | How long a remembered device skips the challenge; `0` turns it off |
| `MFA_STEP_UP_MINUTES` | `15` | 1–1440 | How long a passed challenge satisfies `RequireMfa::step_up()` |
| `MFA_PASSKEY_RP_ID` | `MFA_PASSKEY_ORIGIN`'s host | | The passkeys' relying party, feature `passkeys` |
| `MFA_PASSKEY_ORIGIN` | `APP_URL` | | The origin a passkey answer must come from, feature `passkeys` |

The settings Laravel reads matter too: `CACHE_STORE` holds the attempt counts, so it must be a
store every server shares; the session driver holds the challenge's state, so it must be one every
server reads (`database`, `redis` or `cookie`); and `SESSION_LIFETIME` is how long `mfa:prune`
keeps a used passkey challenge.

## Routes

The package registers none: the pages are the app's, so they look like the rest of it. These are
routes an app writes, as the README's are, and what each handler calls.

| Route | Middleware | Calls |
| --- | --- | --- |
| `GET /two-factor-challenge` | `Authenticate` | The challenge form; `Mfa::challenge_options(&auth)` for a passkey |
| `POST /two-factor-challenge` | `Authenticate` | `Mfa::challenge(&auth, code)`, `.remember_device()` when the box is ticked |
| `POST /two-factor-challenge/email` | `Authenticate` | `Mfa::send_email_code(&auth)` |
| `POST /two-factor-challenge/passkey` | `Authenticate` | `Mfa::challenge_passkey(&auth, credential)` |
| `GET /settings/two-factor` | `Authenticate`, `RequireMfa::setup()` | `factors()`, `recovery_codes_left()`, `passkeys()`, `devices()` |
| `POST /settings/two-factor/totp` | as above | `enable_totp()`, showing `qr_svg()` and `secret` |
| `POST /settings/two-factor/email` | as above | `enable_email()` |
| `POST /settings/two-factor/confirm` | as above | `confirm(code)`, then `generate_recovery_codes()` |
| `POST /settings/two-factor/recovery-codes` | as above | `generate_recovery_codes()` |
| `GET`, `POST /settings/two-factor/passkeys` | as above | `passkey_options()`, then `add_passkey(name, credential)` |
| `DELETE /settings/two-factor/factors/{factor}` | as above | `disable(factor)` |
| `DELETE /settings/two-factor/passkeys/{id}` | as above | `remove_passkey(id)` |
| `DELETE /settings/two-factor/devices/{id}` | as above | `forget_device(id)` |
| `GET`, `POST /login/passkey` | none | `Mfa::login_options()`, then `Mfa::login(&auth, credential)` |
| Everything else | `Authenticate`, `RequireMfa` | The app |

The paths are a suggestion, except the challenge and setup pages, which the provider's
`challenge_page` and `setup_page` must name.

## Read and manage

```rust,ignore
Mfa::for_(&user) -> UserMfa                    // the same as user.mfa()
user.mfa().enabled() -> bool                   // a confirmed factor; recovery codes alone don't count
user.mfa().factors() -> Vec<Factor>            // confirmed ones, the first confirmed first
user.mfa().confirm(&str) -> Factor             // the pending factor the code is for; FactorEnabled
user.mfa().disable(Factor) -> ()               // deletes what it kept; FactorDisabled
UsedCode::spend(user_type: &str, user_id: i64, Factor, &str) -> bool // true for the one call, on any server, that spends it
```

- `confirm` turns on the pending TOTP or email factor the code is right for. The user's first
  factor counts as passing the challenge in this session; another one doesn't. It counts toward
  the attempt limits, and fails with `NotEnabled` when none is pending and `InvalidCode` when the
  code is wrong.
- `disable(Factor::Passkey)` removes every passkey and `disable(Factor::RecoveryCode)` every
  recovery code. Nothing changes, and nothing is dispatched, for a factor that isn't on.
- The last factor off, by `disable` or `remove_passkey`, deletes the recovery codes and forgets
  every remembered device, so neither gets around the next factor turned on.

## TOTP and recovery codes

```rust,ignore
user.mfa().enable_totp() -> TotpSetup          // Err(AlreadyEnabled) when TOTP is confirmed
TotpSetup { secret: String, url: String }      // base32, and the otpauth:// URL
    .qr_svg() -> String                        // the QR code of url, as SVG
user.mfa().generate_recovery_codes() -> Vec<String> // replaces any; RecoveryCodesGenerated
user.mfa().recovery_codes_left() -> u64
```

- `enable_totp` writes a pending `mfa_factors` row with a new 160-bit secret, encrypted with the
  app key, or replaces a pending one. A code works once, with `MFA_TOTP_WINDOW` steps of drift.
- Recovery codes are ten of `XXXXX-XXXXX`, from an alphabet without look-alikes, kept as HMACs
  with the app key. Each works once, and they're shown once: the app shows what
  `generate_recovery_codes` returns.

## Email codes

```rust,ignore
user.mfa().enable_email() -> ()                // a pending factor, and a code to confirm()
Mfa::send_email_code(&Auth<U>) -> ()           // a new code, replacing the last
```

- A code is six digits, mailed as `EmailCodeMail` to `mfa_email()`, kept as an HMAC, and works for
  `MFA_EMAIL_CODE_MINUTES`, once. Sending one replaces the last, so only the newest works.
- The two share one count of `MFA_MAX_ATTEMPTS` mails a minute, kept apart from wrong codes', and
  past it fail with `TooManyAttempts`. `enable_email` fails with `AlreadyEnabled` when email codes
  are on and `Invalid` for a user without an address; `send_email_code` with `401` for a guest and
  `NotEnabled` for a user whose email codes aren't confirmed.

## Passkeys

Feature `passkeys`.

```rust,ignore
user.mfa().passkey_options() -> serde_json::Value       // for navigator.credentials.create()
user.mfa().add_passkey(name: &str, credential: Value) -> Passkey // FactorEnabled with the first
user.mfa().passkeys() -> Vec<Passkey>
user.mfa().remove_passkey(id: i64) -> ()                // FactorDisabled with the last
Mfa::challenge_options(&Auth<U>) -> Value               // for navigator.credentials.get(), the user's passkeys
Mfa::challenge_passkey(&Auth<U>, credential: Value) -> Factor // as Mfa::challenge
Mfa::login_options() -> Value                           // any discoverable passkey
Mfa::login(&Auth<U>, credential: Value) -> U            // signs in, through the second step
```

- The options are webauthn-rs's JSON for `navigator.credentials`, and the credential is the
  browser's answer as JSON. The state between the two requests is in the session.
- An answer that doesn't verify, isn't to this session's options, or was used already is
  `PasskeyRejected`. At the challenge and at sign-in it counts toward the attempt limits.
- `MFA_PASSKEY_ORIGIN` and `MFA_PASSKEY_RP_ID` are checked at boot, which fails with a `Config`
  error for an origin that isn't a URL or an RP ID that isn't its host or a parent of it.
- Passwordless sign-in requires user verification, so it counts as both steps.

## The challenge

```rust,ignore
Mfa::challenge(&Auth<U>, code: &str) -> PendingChallenge // awaits to the Factor it passed with
PendingChallenge::remember_device(self) -> Self          // and remember this browser
Mfa::passed(&Request) -> bool                            // in this session, or a remembered device
```

- `Mfa::passed` is `false` for a guest and for a user who passed no challenge, so for one with no
  factor.

- A guest gets `401`, and a user with no confirmed factor `NotEnabled`.
- `MFA_MAX_ATTEMPTS` wrong codes a minute and `MFA_MAX_DAILY_ATTEMPTS` a day, counted per user type and ID in
  the cache, then `TooManyAttempts` with `retry_after`, the seconds until the next try, which
  `message()` gives in minutes past 90 seconds. Each limit gives its tries back evenly, so once
  the day's 100 are spent, one comes back every 14.4 minutes. A right code clears both counts.
- The day's limit is what holds off a guesser who has the password. With the defaults a code is
  one of about 4 in a million that pass (TOTP's 3 within the window and an email code), so 100
  tries a day pass about 4 times in 10,000, and even odds take about five years. The minute's
  limit alone lets 7,200 a day through: about 3 in 100, and even odds in about 24 days.
- The guesser spends the user's tries too, so the user gets `TooManyAttempts` while it goes on.
  `ChallengeFailed` shows it, and changing the password stops it.
- Passing regenerates the session's ID, notes the user and the time in the session, dispatches
  `ChallengePassed`, and with `.remember_device()` remembers the browser. A wrong code dispatches
  `ChallengeFailed` and fails with `InvalidCode`, or `ExpiredCode` for an email code past
  `MFA_EMAIL_CODE_MINUTES`.

## The middleware

`RequireMfa` lets a request through when its user passed the challenge in this session or is on a
remembered device. Otherwise a user with a confirmed factor is refused with `ChallengeRequired`,
and a user without one with `EnrollmentRequired` once the requirement applies to them and their
grace is over, and let through until then. Put it after `Authenticate`: a guest gets `401`.

`RequireMfa::step_up()` lets a request through when the challenge was passed within
`MFA_STEP_UP_MINUTES`, and refuses it with `StepUpRequired` otherwise. A remembered device doesn't
count, and a user with no factor gets `EnrollmentRequired`, whatever the requirement.

`RequireMfa::setup()` is for the routes that change a user's factors. A user with a confirmed
factor needs the challenge passed within `MFA_STEP_UP_MINUTES`, as for `step_up()`, and gets
`StepUpRequired` otherwise; a user without one goes through, whatever the requirement, to enroll
their first. Without it, a password alone could add a passkey of its own, confirm an app of its
own, or turn off the factor the user had.

The provider turns the refusals into redirects for a browser and `403` for JSON: see
[Setup](#setup).

## Who must have it

- `Requirement::Everyone` applies to every user, and `Roles` to a user whose `mfa_roles()` has one
  of the roles.
- `Organizations`, feature `organization`, applies to the members of an organization whose setting
  `mfa.required` is `true`, in a request where it's the current organization:
  `organization.settings_mut().set("mfa.required", true)`.
- The grace starts the first time the requirement applies to a user, recorded in
  `mfa_requirements`, once per user and organization, whichever server sees them first. The rows
  are never pruned: deleting one would start a new grace.

## Remembered devices

```rust,ignore
user.mfa().devices() -> Vec<RememberedDevice>  // the ones that haven't expired, newest first
user.mfa().forget_device(id: i64) -> ()
user.mfa().forget_devices() -> u64             // every one of the user's, as after a password change
```

- A remembered device is a random token in an encrypted `mfa_device` cookie, kept as an HMAC with
  the user, the browser's name (`Safari on macOS`), its IP and an expiry `MFA_REMEMBER_DAYS` on.
- The cookie goes out with the next response through `RequireMfa` or `step_up()`, which writes the
  row and dispatches `DeviceRemembered`. The requests it lets through note `last_used_at`, once a
  minute at most, and send the cookie again then, so it moves to a new `APP_KEY`.

## Events

| Event | Fields | When |
| --- | --- | --- |
| `FactorEnabled` | `user_type`, `user_id`, `factor` | `confirm`, the first passkey |
| `FactorDisabled` | `user_type`, `user_id`, `factor` | `disable`, the last passkey removed |
| `RecoveryCodesGenerated` | `user_type`, `user_id` | `generate_recovery_codes` |
| `RecoveryCodeUsed` | `user_type`, `user_id`, `left: u64` | a recovery code passes the challenge |
| `ChallengePassed` | `user_type`, `user_id`, `factor` | the challenge, a passkey, a passwordless sign-in |
| `ChallengeFailed` | `user_type`, `user_id` | a wrong code or passkey |
| `DeviceRemembered` | `user_type`, `user_id`, `device_id` | the response that sets a remembered device's cookie |

`user_type` is the model's morph name, and `user_id` the key the package's tables keep, an `i64`. The events that come with a write are
dispatched inside its transaction, so a listener hears them once it commits; `ChallengePassed` and
`ChallengeFailed` are dispatched after it.

## Mail

| Mail | Fields | Subject | View | Sent |
| --- | --- | --- | --- | --- |
| `EmailCodeMail` | `code`, `minutes` | "Your sign-in code is 123456" | `mfa::mail.email-code` | `enable_email`, `Mfa::send_email_code` |
| `FactorEnabledMail` | `factor` | "Two-factor sign-in was turned on" | `mfa::mail.factor-enabled` | `FactorEnabled`, with `.notify()` |
| `RecoveryCodeUsedMail` | `left` | "A recovery code was used to sign in" | `mfa::mail.recovery-code-used` | `RecoveryCodeUsed`, with `.notify()` |

Each goes to `mfa_email()`, and a user without one gets none. Each is sent in the background,
once the change commits, where a failure is reported rather than failing the request. The
plain-text bodies are generated from the views.

## Errors

`Error` is `#[non_exhaustive]`. `MfaError` on `laravel::Error` checks which it is
(`error.is_invalid_code()` and one `is_*` for each), and `Error::from_laravel(&error)` gets it back
to match on its fields.

| Variant | Status | `code()` | `message()`, for the user |
| --- | --- | --- | --- |
| `InvalidCode` | 422 | `invalid_code` | That code isn't right. Try again. |
| `ExpiredCode` | 422 | `expired_code` | That code has expired. Request a new one. |
| `TooManyAttempts { retry_after }` | 429 | `too_many_attempts` | Too many tries. Try again in 42 seconds; past 90 seconds, in minutes, such as "in 8 minutes". |
| `ChallengeRequired` | 403 | `challenge_required` | Confirm it's you with your second factor. |
| `StepUpRequired` | 403 | `step_up_required` | Confirm it's you with your second factor. |
| `EnrollmentRequired` | 403 | `enrollment_required` | Set up two-factor authentication to go on. |
| `NotEnabled` | 422 | `not_enabled` | Two-factor authentication isn't set up. |
| `AlreadyEnabled { factor }` | 409 | `already_enabled` | That's set up already. |
| `PasskeyRejected` | 422 | `passkey_rejected` | That passkey didn't work. Try again. |
| `Invalid { message }` | 422 | `invalid` | That isn't something two-factor can do. |
| `Config { setting, message }` | 500 | `config` | Two-factor authentication isn't set up right yet. |

Its `Display` is for the developer and says what to do next in code, such as "raise
MFA_MAX_ATTEMPTS or MFA_MAX_DAILY_ATTEMPTS if users trip them by honest mistakes". A request that
expects JSON gets the plain message, the code as `error`, and the variant's fields but `message`,
such as `retry_after` in seconds:

```json
{ "message": "Too many tries. Try again in 8 minutes.", "error": "too_many_attempts", "retry_after": 480 }
```

A `Config` error is a `500` the app's error page shows, and fails boot when a setting is wrong.

## Tables and models

The provider's migrations create them all, `mfa_passkeys` too, so turning on the feature later
needs no migration. Each model is `#[non_exhaustive]`; the digests, secrets, passkeys and user
handles are `#[serde(skip)]`, and `UsedCode`'s `code` is a TOTP step or a digest. Every table but
`mfa_previous_keys` has a `user_type`, the user model's morph name, and a query of your own filters
by it beside `user_id`.

| Table | Model | Columns | Unique |
| --- | --- | --- | --- |
| `mfa_factors` | `MfaFactor` | `user_type`, `user_id`, `factor`, `secret` (encrypted), `confirmed_at`, `last_used_at`, timestamps | `user_type`, `user_id`, `factor` |
| `mfa_recovery_codes` | `RecoveryCode` | `user_type`, `user_id`, `code_hash`, `used_at`, `created_at` | `user_type`, `user_id`, `code_hash` |
| `mfa_used_codes` | `UsedCode` | `user_type`, `user_id`, `factor`, `code`, `used_at` | `user_type`, `user_id`, `factor`, `code` |
| `mfa_email_codes` | `EmailCode` | `user_type`, `user_id`, `code_hash`, `expires_at`, `created_at` | `user_type`, `user_id` |
| `mfa_passkeys` | `Passkey` | `user_type`, `user_id`, `name`, `credential_hash`, `user_handle`, `passkey`, `sign_count`, `last_used_at`, timestamps | `credential_hash` |
| `mfa_remembered_devices` | `RememberedDevice` | `user_type`, `user_id`, `token_hash`, `name`, `ip`, `expires_at`, `last_used_at`, `created_at` | `token_hash` |
| `mfa_requirements` | `MfaRequirement` | `user_type`, `user_id`, `organization_id` (`0` outside one), `required_at`, timestamps | `user_type`, `user_id`, `organization_id` |
| `mfa_previous_keys` | none | `previous_key` (encrypted), `created_at` | none |

## mfa:prune

```text
cargo run -- mfa:prune
Pruned 12 used codes, 3 email codes, 1 remembered devices and 2 requirements.
```

Scheduled daily by the provider. It deletes:

- used TOTP codes once `(2 × MFA_TOTP_WINDOW + 2) × 30` seconds have passed, as a step spent at
  the window's edge could pass again until two windows later, and a step more covers clocks a
  little apart;
- used email codes after `MFA_EMAIL_CODE_MINUTES`;
- used passkey challenges after `SESSION_LIFETIME`, as long as a copy of the session could hold
  one;
- email codes and remembered devices that have expired;
- requirements of the provider's users who have no row, and, with `Requirement::Organizations`, of
  organizations that have none.

It keeps the other `mfa_requirements` rows, and used recovery codes, which go when the user
generates new ones.

## mfa:rekey

```text
cargo run -- mfa:rekey
Kept 1 previous keys, re-encrypted 40 TOTP secrets and re-keyed 3 passkeys.
```

Run it after `APP_KEY` changes, while `APP_PREVIOUS_KEYS` holds the old one; running it again is
safe. It encrypts the TOTP secrets and digests the passkeys' credential IDs under the current key,
and keeps each previous key in `mfa_previous_keys`, encrypted under the current one, to look
recovery codes and device tokens up with. It leaves rows its keys can't read, another
application's. The README's [Rotate the app key](../README.md#rotate-the-app-key) says the rest.

## Testing your app

```rust,ignore
let mfa = laravel_mfa::testing::fake();        // any factor also accepts "000000"
mfa.assert_challenge_passed(&user);            // with a code or a passkey, while the fake was on
mfa.assert_email_code_sent(&user);             // by enable_email or Mfa::send_email_code
laravel_mfa::testing::pass_challenge(&user) -> serde_json::Value // for .with_session(..)
```

- `fake()` is per application: every request and scope in it shares the fake, other applications
  in the test process don't, and a second `fake()` starts a new record. Real codes still work, and
  mails are still sent, so `mail::fake()` sees them.
- `assert_challenge_passed` counts `ChallengePassed` events, so `event::fake()`, which holds them,
  hides them from it.
- `fake()` panics outside an application with the provider, and in production. A
  `#[laravel::test]` test runs in its application; outside one, call
  `app.scope(async || testing::fake()).await`.
- `pass_challenge(&user)` is a session already through the second step:
  `app.get("/dashboard").acting_as(&user).with_session(testing::pass_challenge(&user))`.
- Passkeys: webauthn-authenticator-rs 0.6's `SoftPasskey::new(true)`, feature `softpasskey`, answers
  `passkey_options()` and `Mfa::challenge_options(&auth)` as they are. For `Mfa::login_options()`,
  set `publicKey.allowCredentials` to `[{ "type": "public-key", "id": <the credential's id> }]`
  first, as it keeps no discoverable credentials, and set the answer's `response.userHandle` to
  the registration options' `publicKey.user.id`, as it returns none. The README has the code.

## Exact and race-free

- A TOTP or email code works once: spending it inserts `(user_type, user_id, factor, code)` into
  `mfa_used_codes`, whose unique index lets one server's insert in, and the others' change no
  row. A TOTP code is spent as its factor row and time step, so a code seen at the edge of the
  window can't come back, and an app enabled again, a new row, passes its first code at once.
- A recovery code is spent by `UPDATE .. SET used_at = now WHERE id = ? AND used_at IS NULL`, so
  of two servers that read it unused, one changes the row. A factor is confirmed the same way, so
  `FactorEnabled` goes out once.
- Attempts are counted in the cache, so they hold across servers that share a cache store
  (`redis` or `database`), not the `memory` store, which boot refuses in production.
- On MySQL, Laravel Rust 0.3.0, 0.4.0 and 0.5.0's `DatabaseStore::add` can deadlock when requests race on a user's
  expired attempt counter, and the request that loses fails with a `500` before its code is
  checked. Use `redis` there to avoid it.
- TOTP secrets are encrypted with the app key, and decrypt with `APP_PREVIOUS_KEYS` after a
  rotation. Recovery codes, email codes and device tokens are HMACs with the app key, looked up
  under each of the keys, and recovery codes and device tokens under the keys `mfa:rekey` kept.
- A passkey's sign counter is a compare-and-set, `WHERE sign_count < ?`, so a cloned
  authenticator's replay is refused even when two servers verify at once.
- The challenge's state is in the session, never in a server's memory.

## Not in the API, on purpose

- **SMS** and a **WorkOS** bridge: a later pass.
- **A login controller**: the app signs the user in with `auth.login(..)` as it does now, and
  `RequireMfa` takes it from there. The challenge and setup pages are the app's to write; the
  README shows them.
- **Several TOTP apps per user**: one TOTP factor; passkeys are the way to have several devices.
- **Recovery codes that can be shown again**: they're kept as HMACs and shown once, as GitHub
  does.

## Testing the crate

On SQLite, as CI's first job does:

```text
cargo test --all-features --features laravel/database-sqlite
```

Each test makes a database of its own, so the suite on PostgreSQL or MySQL needs a user that may
create databases:

```text
docker run -d --rm --name lmfa-pg -e POSTGRES_PASSWORD=password -e POSTGRES_DB=mfa -p 5432:5432 postgres:16-alpine
TEST_DATABASE_URL=postgres://postgres:password@127.0.0.1:5432/mfa \
  cargo test --all-features --features laravel/database-postgres --lib --tests

docker run -d --rm --name lmfa-mysql -e MYSQL_ROOT_PASSWORD=password -e MYSQL_DATABASE=mfa -p 3306:3306 mysql:8.4
TEST_DATABASE_URL=mysql://root:password@127.0.0.1:3306/mfa \
  cargo test --all-features --features laravel/database-mysql --lib --tests
```

`tests/distributed.rs` runs ten servers on one user at once. Every build names a database driver,
as Laravel Rust's database crate builds only with one.
