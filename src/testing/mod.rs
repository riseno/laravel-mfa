//! Helpers for the application's tests: [`fake`], under which every factor takes `"000000"`, with
//! its assertions, and [`pass_challenge`], a session already through the second step.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use laravel::context::Context;
use laravel::event::Event;
use laravel_http::context::Internals as _;
use serde_json::Value;

use crate::http::challenge::{PASSED, Passed};
use crate::models::user::Owner;
use crate::{ChallengePassed, HasMfa};

/// The code every factor takes under the fake.
const CODE: &str = "000000";

/// What [`fake`] turned on in an application: a container instance the provider registers, so
/// other applications in the same test process aren't faked.
#[derive(Default)]
pub(crate) struct Fakes(Mutex<Option<MfaFake>>);

/// Fake the second step in this application: every factor's code is `"000000"`, at the
/// challenge and when confirming a factor, and the fake records who passed the challenge and who
/// was mailed a code. The real codes still work, and the mails are still sent, so `mail::fake()`
/// sees them.
///
/// Every request and scope in the application shares the fake, but other applications don't. A
/// second `fake()` starts a new record.
///
/// ```no_run
/// use laravel::testing::prelude::*;
/// # #[laravel::model::model]
/// # #[derive(laravel::auth::Authenticatable)]
/// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
/// # impl laravel_mfa::HasMfa for User {}
///
/// # async fn example(app: laravel::Application, user: User) {
/// let mfa = app.scope(async || laravel_mfa::testing::fake()).await;
///
/// app.post("/two-factor-challenge")
///     .acting_as(&user)
///     .json(serde_json::json!({ "code": "000000" }))
///     .await
///     .assert_successful();
/// mfa.assert_challenge_passed(&user);
/// # }
/// ```
///
/// # Panics
///
/// Outside an application that registers the `MfaServiceProvider`, and in production, where a
/// code anyone knows would let anyone through.
#[track_caller]
pub fn fake() -> MfaFake {
    let fakes = Context::current()
        .and_then(|context| context.services().built::<Fakes>())
        .expect("`laravel_mfa::testing::fake()` needs an application that registers the MfaServiceProvider, as in its scope");
    assert!(
        !laravel::config().app.env.is_production(),
        "`laravel_mfa::testing::fake()` lets anyone through with \"000000\", so it refuses to run where APP_ENV is production",
    );
    let fake = MfaFake::default();
    *fakes.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(fake.clone());
    fake
}

/// The fake [`fake`] turned on, and what it recorded.
#[derive(Clone, Debug, Default)]
pub struct MfaFake {
    records: Arc<Mutex<Records>>,
}

#[derive(Debug, Default)]
struct Records {
    /// Who passed the challenge, by user type and the key the package's tables keep.
    passed: Vec<(&'static str, i64)>,
    /// Who was mailed an email code.
    emailed: Vec<(&'static str, i64)>,
}

impl MfaFake {
    /// Assert that `user` passed the challenge, with a code or a passkey, while the fake was on.
    /// It counts the `ChallengePassed` events, so `event::fake()`, which holds them, hides them
    /// from it.
    ///
    /// # Panics
    ///
    /// When they didn't.
    #[track_caller]
    pub fn assert_challenge_passed<U: HasMfa>(&self, user: &U) {
        let Owner {
            user_type,
            user_id: id,
        } = user.mfa().owner();
        let passed = self.records().passed.contains(&(user_type, id));
        assert!(passed, "user {id} didn't pass the MFA challenge");
    }

    /// Assert that `user` was mailed an email code, by `enable_email` or `Mfa::send_email_code`,
    /// while the fake was on.
    ///
    /// # Panics
    ///
    /// When they weren't.
    #[track_caller]
    pub fn assert_email_code_sent<U: HasMfa>(&self, user: &U) {
        let Owner {
            user_type,
            user_id: id,
        } = user.mfa().owner();
        let emailed = self.records().emailed.contains(&(user_type, id));
        assert!(emailed, "user {id} wasn't mailed an MFA email code");
    }

    fn records(&self) -> MutexGuard<'_, Records> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A session in which `user` passed the challenge just now, for a test request's
/// `.with_session(..)`, so a page behind `RequireMfa` lets them through. It reads the clock of
/// the application whose scope it's called in, and the system's outside one.
///
/// ```no_run
/// use laravel::testing::prelude::*;
/// # #[laravel::model::model]
/// # #[derive(laravel::auth::Authenticatable)]
/// # pub struct User { pub id: u64, #[serde(skip)] pub password: laravel::hash::PasswordHash, #[serde(skip)] pub remember_token: Option<laravel::auth::RememberToken> }
/// # impl laravel_mfa::HasMfa for User {}
///
/// # async fn example(app: laravel::Application, user: User) {
/// app.get("/dashboard")
///     .acting_as(&user)
///     .with_session(laravel_mfa::testing::pass_challenge(&user))
///     .await
///     .assert_ok();
/// # }
/// ```
pub fn pass_challenge<U: HasMfa>(user: &U) -> Value {
    let Owner { user_type, user_id } = user.mfa().owner();
    let passed = Passed {
        user_type: user_type.to_owned(),
        user_id,
        at: laravel_http::clock::system_timestamp().as_second(),
    };
    serde_json::json!({ PASSED: passed })
}

/// The application's fake, if a test turned it on.
fn current() -> Option<MfaFake> {
    let fakes = Context::current()?.services().built::<Fakes>()?;
    fakes
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Whether `code` passes under the fake: `"000000"`, once a test turned it on.
pub(crate) fn accepts(code: &str) -> bool {
    code.trim() == CODE && current().is_some()
}

/// Note that `user_id` was mailed an email code.
pub(crate) fn emailed(owner: Owner) {
    if let Some(fake) = current() {
        fake.records()
            .emailed
            .push((owner.user_type, owner.user_id));
    }
}

/// Note who passed the challenge: a listener the provider registers.
pub(crate) async fn passed(event: Event<ChallengePassed>) {
    if let Some(fake) = current() {
        fake.records().passed.push((event.user_type, event.user_id));
    }
}
