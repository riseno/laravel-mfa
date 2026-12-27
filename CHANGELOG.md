# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
[Semantic Versioning](https://semver.org/).

## 0.5.0

2026-12-27. Support for Laravel Rust 0.7.0 (and laravel-organization 0.6 for the `organization`
feature). 0.4 is for Laravel Rust 0.5. No change to the package's API or tables.

### Upgrading

Move your app to Laravel Rust 0.7, following its
[upgrade guide](https://github.com/laravel/rust/blob/v0.7.0/docs/upgrade.md) for 0.6 and 0.7, and
to laravel-organization 0.6 if you use it.

## 0.4.0

2026-12-25. More than one kind of user in one database, and `APP_KEY` rotation that keeps what was
made under the old key.

### Upgrading

- Run `migrate`: it adds `user_type` to the tables and labels the rows you have with the morph name
  of the provider's model (`user` for `User`). Run it from the application whose users they are.
- If two user models shared the tables by keeping their IDs apart, set the other's rows'
  `user_type` in a migration of yours.
- Users pass the challenge once more, as a 0.3 session names no user type.
- `UsedCode::spend` takes the user's type first. Filter your own queries on the models by
  `user_type` as well as `user_id`.
- The [README](README.md#upgrade-from-03) has the details.

### Added

- `user_type`, the user model's morph name, in every row's key, so two user types with one ID share
  no secret, code, device, requirement, pass or attempt count. The models and events carry it.
- `mfa:rekey`, run after `APP_KEY` changes: TOTP secrets and passkeys move to the new key, and the
  old one is kept, encrypted, for recovery codes and device tokens. Table `mfa_previous_keys`.
- `Mfa::passed(&request)`: whether the signed-in user passed the challenge, in this session or on a
  remembered device.

### Changed

- `mfa:prune` also deletes the requirements of users who are gone and, with
  `Requirement::Organizations`, of purged organizations.
- A remembered device's cookie is sent again as `last_used_at` moves, so it follows a new `APP_KEY`.

## 0.3.0

2026-12-23. Support for Laravel Rust 0.5.0 (and laravel-organization 0.5 for the `organization`
feature). 0.2 is for Laravel Rust 0.4.

### Changed

- Needs `laravel-rust` `=0.5.0`, and `laravel-rust-http` `=0.5.0`, which the package pins for the
  session's internals. No public API changed, and nothing else was forced: the 0.5.0 breaks don't
  touch the package.
- Laravel Rust 0.5.0 runs a write outside a transaction again after a dropped connection. Every
  count, spend and replace the package makes is in a transaction or is one `insert_or_ignore`,
  `upsert` or `delete` that applies once the same way twice, so none can double.

## 0.2.0

2026-12-20. Support for Laravel Rust 0.4.0 (and laravel-organization 0.3 for the `organization`
feature). 0.1 is for Laravel Rust 0.3.

### Changed

- Needs `laravel-rust` `=0.4.0`, and `laravel-rust-http` `=0.4.0`, which the package pins for the
  session's internals. No public API changed.
- Laravel Rust 0.4.0 gives the remember-me cookie no expiry date, so users who signed in with it
  sign in again once their sessions expire. The package's remembered devices aren't affected.

### Fixed

- `add_passkey` refuses a name of more than 255 characters with `Invalid`. Its insert is
  `INSERT IGNORE` on MySQL, which cut the name and wrote it. The other `insert_or_ignore` calls
  take only enums, ids, timestamps, 64-character digests and a UUID, and need no check.

## 0.1.0

2026-12-13. The first version: multi-factor sign-in for Laravel Rust 0.3, on SQLite, PostgreSQL
and MySQL. The [README](README.md) shows each part and [docs/api.md](docs/api.md) lists every
item.

### Added

- `HasMfa` on the user model, with `user.mfa()` (or `Mfa::for_(&user)`) for one user's factors:
  `enabled`, `factors`, `confirm` and `disable`.
- Authenticator apps: `enable_totp` with the secret, the `otpauth://` URL and `qr_svg()`, a
  window of `MFA_TOTP_WINDOW` steps, and each code good once for that app, so an app enabled
  again passes its first code at once.
- Ten recovery codes of `XXXXX-XXXXX`, kept as HMACs and shown once, with `RecoveryCodeUsed` and
  how many are left.
- Email codes: `enable_email` and `Mfa::send_email_code`, six digits that work for
  `MFA_EMAIL_CODE_MINUTES`, the newest only, mailed as `EmailCodeMail`, and `ExpiredCode` for
  one past its time.
- Passkeys, feature `passkeys`: `passkey_options` and `add_passkey`, `Mfa::challenge_passkey` as
  the second step, and passwordless sign-in with `Mfa::login_options` and `Mfa::login`, with
  `MFA_PASSKEY_ORIGIN` and `MFA_PASSKEY_RP_ID`.
- `Mfa::challenge(&auth, code)` for any code, with `MFA_MAX_ATTEMPTS` a minute and
  `MFA_MAX_DAILY_ATTEMPTS` a day counted across servers, and `.remember_device()` to skip it on
  that browser for `MFA_REMEMBER_DAYS`.
- `RequireMfa`, which sends a browser to the challenge or setup page and gives JSON a `403`, and
  `RequireMfa::step_up()` for a challenge passed within `MFA_STEP_UP_MINUTES`, and
  `RequireMfa::setup()` for the pages that change a user's factors: a recent challenge for a user
  with one, open to a user without.
- `Requirement::Everyone` and `Requirement::roles(..)`, and `Requirement::Organizations` with
  feature `organization`, each with a grace of `MFA_GRACE_DAYS` that starts once per user.
- Remembered devices: `devices`, `forget_device` and `forget_devices`.
- Seven events, and `.notify()` on the provider for `FactorEnabledMail` and
  `RecoveryCodeUsedMail`.
- `mfa:prune`, scheduled daily, for used codes, expired email codes and expired devices.
- `laravel_mfa::testing`: `fake()`, under which every factor takes `"000000"`, its assertions, and
  `pass_challenge(&user)`.
- Errors with a status, a plain message, a code and a JSON body, a wait given in minutes past 90
  seconds, and boot checks for settings out of range, pages that aren't paths, a passkey origin
  or RP ID that isn't one, and the `memory` cache store in production.
