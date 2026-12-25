//! Ten servers on one database and one cache store, as production runs them, at once on one user's
//! codes: each code passes on one server once, and the attempt limit counts the tries of all ten
//! together.

mod challenge;
mod common;
#[cfg(feature = "passkeys")]
mod passkey;
mod routes;

use challenge::{code_at, enrolled};
use common::{Cluster, User, user};
use laravel::auth::Auth;
use laravel::mail;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_mfa::{EmailCodeMail, Factor, HasMfa, Mfa, MfaServiceProvider, UsedCode};
use serde_json::json;

const NOW: &str = "2026-12-13T09:30:00Z";
/// Two TOTP steps after [`NOW`], for a code [`enrolled`] didn't spend.
const LATER: &str = "2026-12-13T09:31:00Z";

async fn send_code(auth: Auth<User>) -> laravel::Result<()> {
    Mfa::send_email_code(&auth).await
}

/// Ten servers with the pages, `POST /challenge`, `POST /email-code` and, with passkeys, their
/// routes, sharing the database's cache store and keeping sessions in cookies. Each has one
/// connection, so this file's tests at once stay within PostgreSQL's 100.
async fn servers() -> Cluster {
    routes::cluster_with(10, MfaServiceProvider::new(), |app, _| {
        let app = app
            .with_envs([
                ("CACHE_STORE", "database"),
                ("SESSION_DRIVER", "cookie"),
                ("DB_MAX_CONNECTIONS", "1"),
            ])
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.post("/challenge", challenge::challenge_route);
                    route.post("/email-code", send_code);
                });
            });
        #[cfg(feature = "passkeys")]
        let app = passkey::with_passkeys(app);
        app
    })
    .await
}

/// Every server's answer to `taylor`'s challenge with `code`, all at once.
async fn race(cluster: &Cluster, taylor: &User, code: &str) -> Vec<TestResponse> {
    cluster
        .race(10, |i| {
            let request = cluster.apps[i]
                .post("/challenge")
                .acting_as(taylor)
                .json(json!({ "code": code }));
            Box::pin(async move { request.await })
        })
        .await
}

/// The one response that passed for `factor`, after checking that every other was refused.
fn winner<'a>(responses: &'a [TestResponse], factor: &str) -> &'a TestResponse {
    let answers: Vec<String> = responses.iter().map(TestResponse::text).collect();
    let refused = answers
        .iter()
        .filter(|answer| *answer == "invalid_code" || *answer == "too_many_attempts");
    assert_eq!(refused.count(), answers.len() - 1, "{answers:?}");
    let passed = answers.iter().position(|answer| answer == factor);
    &responses[passed.unwrap_or_else(|| panic!("none passed for {factor}: {answers:?}"))]
}

/// The code `work` mailed, on server `i`.
async fn mailed(cluster: &Cluster, i: usize, work: impl AsyncFnOnce()) -> String {
    cluster
        .on(i, async || {
            let mail = mail::fake();
            work().await;
            let sent = mail.sent::<EmailCodeMail>();
            sent.last()
                .expect("a code was mailed")
                .mailable()
                .code
                .clone()
        })
        .await
}

/// The code server `i` mails `taylor` when they ask for one.
async fn send(cluster: &Cluster, i: usize, taylor: &User) -> String {
    mailed(cluster, i, async || {
        cluster.apps[i]
            .post("/email-code")
            .acting_as(taylor)
            .header("Sec-Fetch-Site", "same-origin")
            .await
            .assert_successful();
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_servers_spend_one_code_once() {
    let cluster = servers().await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let user_id = i64::try_from(taylor.id).unwrap();

    // The same TOTP step, given to every server twice over, all at once...
    let spent = cluster
        .race(20, |_| {
            Box::pin(
                async move { UsedCode::spend("user", user_id, Factor::Totp, "59000001").await },
            )
        })
        .await;
    let spent: Vec<bool> = spent.into_iter().map(Result::unwrap).collect();
    assert_eq!(spent.iter().filter(|&&won| won).count(), 1, "{spent:?}");

    cluster
        .on(3, async || {
            let rows = UsedCode::query()
                .filter(UsedCode::user_id.eq(user_id))
                .count()
                .await
                .unwrap();
            assert_eq!(rows, 1);
            // ...and an email code's digest is a code of its own, even with the same text.
            assert!(
                UsedCode::spend("user", user_id, Factor::Email, "59000001")
                    .await
                    .unwrap()
            );
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_totp_code_passes_on_one_server() {
    let cluster = servers().await;
    let (taylor, secret) = enrolled(&cluster, NOW).await;
    cluster.travel_to(LATER);

    winner(
        &race(&cluster, &taylor, &code_at(&secret, LATER)).await,
        "Totp",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_code_passes_on_one_server() {
    let cluster = servers().await;
    let (taylor, _) = enrolled(&cluster, NOW).await;
    let codes = cluster.on(0, async || taylor.mfa().generate_recovery_codes().await);
    let code = codes.await.unwrap().remove(0);

    winner(&race(&cluster, &taylor, &code).await, "RecoveryCode");
    let left = cluster.on(5, async || taylor.mfa().recovery_codes_left().await);
    assert_eq!(left.await.unwrap(), 9);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_email_code_passes_on_one_server_and_wrong_codes_count_on_all() {
    let cluster = servers().await;
    cluster.travel_to(NOW);
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let code = mailed(&cluster, 0, async || {
        taylor.mfa().enable_email().await.unwrap();
    })
    .await;
    let confirmed = cluster.on(0, async || taylor.mfa().confirm(&code).await);
    assert_eq!(confirmed.await.unwrap(), Factor::Email);

    let code = send(&cluster, 1, &taylor).await;
    winner(&race(&cluster, &taylor, &code).await, "Email");

    // A minute on, the limit is full again: one wrong code, then ten at once, and four more are
    // counted. The first goes alone because on MySQL, laravel-rust 0.3.0's database store
    // deadlocks when servers replace an expired bucket at once.
    cluster.travel_to(LATER);
    let code = send(&cluster, 2, &taylor).await;
    let answer = challenge::challenge(&cluster.apps[0], &taylor, "abcdef").await;
    assert_eq!(answer, "invalid_code");
    let answers: Vec<String> = race(&cluster, &taylor, "abcdef")
        .await
        .iter()
        .map(TestResponse::text)
        .collect();
    let count = |error: &str| answers.iter().filter(|answer| *answer == error).count();
    assert_eq!(count("invalid_code"), 4, "{answers:?}");
    assert_eq!(count("too_many_attempts"), 6, "{answers:?}");
    let answer = challenge::challenge(&cluster.apps[3], &taylor, &code).await;
    assert_eq!(answer, "too_many_attempts");

    cluster.travel_to("2026-12-13T09:32:00Z");
    assert_eq!(
        challenge::challenge(&cluster.apps[4], &taylor, &code).await,
        "Email"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_codes_stop_at_the_daily_limit_on_all_servers() {
    let cluster = servers().await;
    let (taylor, secret) = enrolled(&cluster, NOW).await;
    let wrong = async |minute: usize, tries: usize| {
        cluster.travel_to(&format!("2026-12-13T10:{minute:02}:00Z"));
        let mut answers = Vec::new();
        for i in 0..tries {
            let app = &cluster.apps[(minute + i) % 10];
            answers.push(challenge::challenge(app, &taylor, "abcdef").await);
        }
        answers
    };

    // Five a minute, as many as a minute allows, across the servers: the day's 100 are checked,
    // and one more, as the day gives one back every 14.4 minutes...
    let [checked, refused] = ["invalid_code", "too_many_attempts"];
    for minute in 0..20 {
        assert_eq!(wrong(minute, 5).await, [checked; 5]);
    }
    assert_eq!(
        wrong(20, 5).await,
        [checked, refused, refused, refused, refused]
    );
    // ...and a minute later, with the minute's five back, none until the day gives one back.
    assert_eq!(wrong(21, 1).await, [refused]);
    assert_eq!(wrong(30, 2).await, [checked, refused]);

    // A right code clears the count.
    cluster.travel_to("2026-12-13T10:45:00Z");
    let code = code_at(&secret, "2026-12-13T10:45:00Z");
    assert_eq!(
        challenge::challenge(&cluster.apps[3], &taylor, &code).await,
        "Totp"
    );
    assert_eq!(wrong(45, 5).await, [checked; 5]);
}

#[cfg(feature = "passkeys")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_answer_passes_on_one_server() {
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;

    let cluster = servers().await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let mut key = SoftPasskey::new(true);
    passkey::register(&cluster, &taylor, &mut key).await;

    let (options, credential) = passkey::answer(&cluster, 2, &taylor, &mut key).await;
    let responses = cluster
        .race(10, |i| {
            let request = passkey::post(&cluster, i, "/challenge/passkey")
                .acting_as(&taylor)
                .with_cookies_from(&options)
                .json(&credential);
            Box::pin(async move { request.await })
        })
        .await;
    let statuses: Vec<u16> = responses
        .iter()
        .map(|response| response.status().as_u16())
        .collect();
    let refused = statuses
        .iter()
        .filter(|&&status| [422, 429].contains(&status));
    assert_eq!(refused.count(), 9, "{statuses:?}");
    let passed = responses
        .iter()
        .find(|response| response.status().is_success())
        .expect("one passed");
    cluster.apps[3]
        .get("/dashboard")
        .acting_as(&taylor)
        .with_cookies_from(passed)
        .await
        .assert_ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_passing_session_steps_up_on_every_server() {
    let cluster = servers().await;
    let (taylor, secret) = enrolled(&cluster, NOW).await;
    cluster.travel_to(LATER);
    let responses = race(&cluster, &taylor, &code_at(&secret, LATER)).await;
    let passed = winner(&responses, "Totp");
    let refused = responses.iter().find(|response| response.text() != "Totp");
    let account = |i: usize, session: &TestResponse| {
        cluster.apps[i]
            .get("/account")
            .acting_as(&taylor)
            .with_cookies_from(session)
    };

    for i in 0..10 {
        account(i, passed).await.assert_ok();
    }
    account(0, refused.unwrap())
        .await
        .assert_redirect_to("/two-factor-challenge");
    cluster.travel_to("2026-12-13T09:46:01Z");
    account(1, passed)
        .await
        .assert_redirect_to("/two-factor-challenge");
}
