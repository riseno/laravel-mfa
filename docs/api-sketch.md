# API sketch

Written before the code, as the owner's rule 1 asks. It shows the public API on one screen, the
concepts it has and the ones it leaves out, and why. The README and `docs/api.md` describe what
shipped.

## The whole package in one screen

```rust,ignore
use laravel_mfa::prelude::*;

// Setup: src/app.rs, src/models/user.rs and src/routes.rs
providers.add(
    MfaServiceProvider::<User>::new()
        .require(Requirement::roles(["admin"]))         // or Everyone, Organizations; default: nobody
        .challenge_page("/two-factor-challenge")       // where RequireMfa sends a user to pass
        .setup_page("/settings/two-factor"),           // where it sends one who must enroll
);
impl HasMfa for User {}                                 // reads `email` and `role`; override either
route.middleware(RequireMfa).group(|route| ..);         // signed in and through the second step
route.middleware(RequireMfa::step_up()).group(|route| ..); // and passed it within MFA_STEP_UP_MINUTES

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
user.mfa().devices().await?;                            // Vec<RememberedDevice>; .forget_devices() signs them out

// Tests
let mfa = laravel_mfa::testing::fake();                 // every code is "000000"
mfa.assert_challenge_passed(&user);
```

## Concepts, and only these

| Concept | What it is |
| --- | --- |
| `HasMfa` | A trait for the user model, as Cashier's `Billable`; `user.mfa()` is its entry point |
| `UserMfa` | One user's factors: enable, confirm, disable, recovery codes, passkeys, devices |
| `Mfa` | The facade for the signed-in request: `challenge`, `send_email_code`, `challenge_passkey`, `login`; `Mfa::for_(&user)` is `user.mfa()` |
| `Factor` | `Totp`, `RecoveryCode`, `Email`, `Passkey` |
| `MfaFactor` | A model: one user's factor, its encrypted secret, and when it was confirmed and last used |
| `Requirement` | Who must have MFA: `None` (default), `Everyone`, `Roles(..)`, `Organizations` |
| `RequireMfa`, `RequireStepUp` | The middleware: the challenge for a user with MFA, the setup page for one who must enroll; `RequireMfa::step_up()` for a recent challenge |
| `RecoveryCode`, `UsedCode`, `EmailCode`, `Passkey`, `RememberedDevice`, `MfaRequirement` | The other models, one per table |
| `MfaConfig` | The settings, from `MFA_*` variables |
| Events | `FactorEnabled`, `FactorDisabled`, `RecoveryCodesGenerated`, `RecoveryCodeUsed`, `ChallengePassed`, `ChallengeFailed`, `DeviceRemembered` |
| Mail | `EmailCodeMail`, `FactorEnabledMail`, `RecoveryCodeUsedMail` |

## Names, and why

- **`user.mfa()`** as Cashier's `user.subscription()`: everything about one user's factors hangs
  off it. `Mfa::for_(&user)` is the same thing for code that reads better from the facade; `for`
  is a keyword, so the method is `for_`, as laravel-rewards has it.
- **`Mfa::challenge(&auth, code)`**: the second step is about the signed-in request, so it takes
  the `Auth<User>` extractor, not a user. It works out which factor the code is: a recovery code
  has a dash, and a six-digit code is tried against the user's TOTP, then their email code. One
  call, so the challenge form has one field.
- **`confirm(code)`**, not `confirm_totp`: a factor is pending until its first code comes back,
  and the user has one pending at a time in practice. Fortify's word.
- **`remember_device()`** on the challenge, not a separate call: the user ticks a box on the same
  form.
- **`step_up()`** on the middleware, as Laravel's `password.confirm`: the same challenge passed
  again, within a window.
- **`Requirement`**, not a callback: the three policies the owner named, plus `None`. An app with
  its own rule leaves it `None` and sends users to the setup page itself.

## Every public item

`✓` marks what the foundation step built; steps 2–4 build the rest with these signatures.

### Setup

```rust,ignore
MfaServiceProvider::<U: HasMfa>::new() -> Self                                // ✓
    .require(Requirement) -> Self                                              // ✓ default Requirement::None
    .challenge_page(path) -> Self                                              // ✓ default "/two-factor-challenge"
    .setup_page(path) -> Self                                                  // ✓ default "/settings/two-factor"

pub trait HasMfa: Model<Key: UserKey> + Authenticatable + Serialize {          // ✓ Key: u64 or i64
    fn mfa(&self) -> UserMfa<'_, Self>;                                        // ✓
    fn mfa_email(&self) -> Option<String>;                                     // ✓ default: the `email` column
    fn mfa_roles(&self) -> Vec<String>;                                        // ✓ default: the `role` column
}

Requirement::{None, Everyone, Roles(Vec<String>), Organizations}               // ✓ Organizations: feature `organization`
Requirement::roles(["admin", "billing"]) -> Requirement                       // ✓
RequireMfa                                                                     // ✓ middleware
RequireMfa::step_up() -> RequireStepUp                                         // ✓ middleware
```

Boot refuses, with an error that names the setting to fix: an `MFA_*` number out of range, and a
challenge or setup page that isn't a path.

### Settings (`MfaConfig`, ✓)

| Variable | Default | What it sets |
| --- | --- | --- |
| `MFA_ISSUER` | the app's name | The name authenticator apps show beside the code |
| `MFA_TOTP_WINDOW` | `1` | How many 30-second steps before and after now a TOTP code may be from |
| `MFA_EMAIL_CODE_MINUTES` | `10` | How long an email code works |
| `MFA_MAX_ATTEMPTS` | `5` | Wrong codes a user may try a minute, across servers |
| `MFA_GRACE_DAYS` | `7` | How long a user who must have MFA may sign in without it |
| `MFA_REMEMBER_DAYS` | `30` | How long a remembered device skips the challenge; `0` turns it off |
| `MFA_STEP_UP_MINUTES` | `15` | How long a passed challenge satisfies `RequireMfa::step_up()` |
| `MFA_PASSKEY_RP_ID` | `APP_URL`'s host | The passkeys' relying party, feature `passkeys` |
| `MFA_PASSKEY_ORIGIN` | `APP_URL` | The origin a passkey answer must come from |

### Read and manage (✓)

```rust,ignore
Mfa::for_(&user) -> UserMfa                              // ✓ the same as user.mfa()
user.mfa().enabled() -> bool                             // ✓ a confirmed factor; recovery codes alone don't count
user.mfa().factors() -> Vec<Factor>                      // ✓ confirmed ones, the first confirmed first
user.mfa().disable(Factor) -> ()                         // ✓ deletes what it kept; FactorDisabled
UsedCode::spend(user_id, Factor, code) -> bool           // ✓ true for the one call, on any server, that spends it
```

### TOTP and recovery codes (step 2)

```rust,ignore
user.mfa().enable_totp() -> TotpSetup                    // Err(AlreadyEnabled) when TOTP is confirmed
TotpSetup { secret: String, url: String }  .qr_svg() -> String
user.mfa().confirm(code) -> Factor                       // ✓ the factor it confirmed; FactorEnabled
user.mfa().generate_recovery_codes() -> Vec<String>      // replaces any; RecoveryCodesGenerated
user.mfa().recovery_codes_left() -> u64
```

- `enable_totp` writes a pending `mfa_factors` row with a new 160-bit secret, encrypted with the
  app key, or replaces a pending one. `confirm` accepts its code once, with `MFA_TOTP_WINDOW`
  steps of drift.
- Recovery codes are ten of `XXXXX-XXXXX` from an alphabet without look-alikes, kept as HMACs of
  the app key, and each works once.

### Email codes and passkeys (step 3)

```rust,ignore
user.mfa().enable_email() -> ()                          // a pending factor, and a code to confirm()
Mfa::send_email_code(&Auth<U>) -> ()                     // a new code, replacing the last; rate-limited

// feature `passkeys`
user.mfa().passkey_options() -> serde_json::Value        // for navigator.credentials.create()
user.mfa().add_passkey(name, credential: serde_json::Value) -> Passkey   // FactorEnabled once the first
user.mfa().passkeys() -> Vec<Passkey>
user.mfa().remove_passkey(id: i64) -> ()                 // FactorDisabled with the last
Mfa::challenge_options(&Auth<U>) -> serde_json::Value    // for navigator.credentials.get(), the user's passkeys
Mfa::challenge_passkey(&Auth<U>, credential) -> Factor   // as Mfa::challenge
Mfa::login_options() -> serde_json::Value                // any discoverable passkey
Mfa::login(&Auth<U>, credential) -> U                    // signs in, through the second step
```

- An email code is six digits, kept as an HMAC, works for `MFA_EMAIL_CODE_MINUTES`, and once.
  Sending one replaces the last, so only the newest works.
- The registration and authentication state between the two requests is in the session.
  Passwordless sign-in requires user verification, so it counts as both steps.

### The challenge (✓)

```rust,ignore
Mfa::challenge(&Auth<U>, code: &str) -> PendingChallenge                      // ✓
PendingChallenge .remember_device()                                            // ✓ awaits to Factor
```

- No user signed in is a `401`. A user with no confirmed factor gets `NotEnabled`.
- `MFA_MAX_ATTEMPTS` wrong codes a minute, counted per user in the cache, then `TooManyAttempts`
  until the minute is up. A right code clears the count.
- Passing regenerates the session's ID, notes the user and the time in the session, dispatches
  `ChallengePassed`, and with `.remember_device()` remembers the browser. A wrong code dispatches
  `ChallengeFailed` and fails with `InvalidCode`.

### The middleware (✓)

`RequireMfa` on a route lets a request through when its user passed the challenge in this session
or is on a remembered device. A user with a confirmed factor otherwise goes to the challenge page,
with the page they asked for kept for `Redirect::intended`. A user without one goes to the setup
page once the requirement applies and their grace is over, and through until then. A request that
expects JSON gets `403` with `challenge_required` or `enrollment_required` instead. A guest gets
`401`: put `RequireMfa` after `Authenticate`.

`RequireMfa::step_up()` lets a request through when the challenge was passed within
`MFA_STEP_UP_MINUTES`, and sends it to the challenge page otherwise (`step_up_required` for JSON).
A remembered device doesn't count.

### Policy, step-up and devices (step 4)

```rust,ignore
user.mfa().devices() -> Vec<RememberedDevice>
user.mfa().forget_devices() -> u64                       // every remembered device of the user
user.mfa().forget_device(id: i64) -> ()
```

- `Requirement::Roles` applies to a user whose `mfa_roles()` has one of the roles, and
  `Organizations` to every member of an organization whose setting `mfa.required` is `true`
  (`organization.settings_mut().set("mfa.required", true)`).
- The grace starts the first time the requirement applies to a user, recorded in
  `mfa_requirements`, so it starts once per user and organization, whichever server sees them
  first.
- A remembered device is a random token in an encrypted cookie, kept as an HMAC with the user, the
  browser's name and IP, and an expiry.

### Events (✓)

| Event | Fields | When |
| --- | --- | --- |
| `FactorEnabled` | `user_id`, `factor` | `confirm`, the first passkey |
| `FactorDisabled` | `user_id`, `factor` | `disable`, the last passkey removed |
| `RecoveryCodesGenerated` | `user_id` | `generate_recovery_codes` |
| `RecoveryCodeUsed` | `user_id`, `left: u64` | a recovery code passes the challenge |
| `ChallengePassed` | `user_id`, `factor` | the challenge, a passkey, a passwordless sign-in |
| `ChallengeFailed` | `user_id` | a wrong code or passkey |
| `DeviceRemembered` | `user_id`, `device_id` | `.remember_device()` |

Each is dispatched inside the transaction that wrote it, so it's heard once it commits.

### Mail (steps 3 and 5)

`EmailCodeMail` carries the email code. `FactorEnabledMail` and `RecoveryCodeUsedMail` tell the
user that their sign-in changed, sent when the provider is given `.notify()`.

### Testing (step 5)

```rust,ignore
let mfa = laravel_mfa::testing::fake();                  // any factor accepts "000000"
mfa.assert_challenge_passed(&user);
mfa.assert_email_code_sent(&user);
laravel_mfa::testing::pass_challenge(&session, &user);  // a session through the second step
```

### Errors (✓)

`Error`, with `MfaError` on `laravel::Error` (`error.is_invalid_code()` and one `is_*` for each),
`Error::from_laravel(&error)`, `error.message()` for the user, and `error.code()`. Variants:
`InvalidCode`, `TooManyAttempts`, `ChallengeRequired`, `EnrollmentRequired`, `StepUpRequired`,
`NotEnabled`, `AlreadyEnabled`, `PasskeyRejected`, `Invalid`, `Config`.

## Exact and race-free

- A TOTP or email code works once: spending it inserts `(user_id, factor, code)` into
  `mfa_used_codes`, whose unique index lets one server's insert in, and the others' change no
  row. A TOTP code is its time step, so a code seen at the edge of the window can't come back.
- A recovery code is spent by `UPDATE .. SET used_at = now WHERE id = ? AND used_at IS NULL`, so
  of two servers that read it unused, one changes the row.
- Attempts are counted in the cache, so they hold across servers that share a cache store
  (Redis or the database), not the `memory` store.
- TOTP secrets are encrypted with the app key, and decrypt with `APP_PREVIOUS_KEYS` after a
  rotation. Recovery codes, email codes and device tokens are HMACs with the app key, looked up
  under each of the keys.
- A passkey's sign counter is a compare-and-set, `WHERE sign_count < ?`, so a cloned
  authenticator's replay is refused even when two servers verify at once.
- The challenge's state is in the session, never in a server's memory.

## Not in the API, on purpose

- **SMS** and a **WorkOS** bridge: a later pass.
- **A login controller**: the app signs the user in with `auth.login(..)` as it does now, and
  `RequireMfa` takes it from there. Fortify's routes are the app's to write; the README shows them.
- **Several TOTP apps per user**: one TOTP factor; passkeys are the way to have several devices.
- **Encrypted recovery codes that can be shown again**: they're shown once, as GitHub does.
