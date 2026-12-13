//! An authenticator app: set up, confirmed, then through the challenge, each code once.

mod challenge;
mod common;

use challenge::{challenge, code_at, enrolled, rotated, servers};
use laravel_mfa::prelude::*;

const CONFIRMED: &str = "2026-12-13T09:30:00Z";
const LATER: &str = "2026-12-13T09:30:30Z";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_newest_setup_confirms() {
    let cluster = servers(2).await;
    cluster.travel_to(CONFIRMED);
    cluster
        .on(0, async || {
            let taylor = common::user("Taylor").await;
            let first = taylor.mfa().enable_totp().await.unwrap();
            let second = taylor.mfa().enable_totp().await.unwrap();
            assert!(second.qr_svg().starts_with("<?xml"));
            assert!(second.url.starts_with("otpauth://totp/"), "{}", second.url);
            assert!(second.url.contains(&second.secret));

            let stale = taylor
                .mfa()
                .confirm(&code_at(&first.secret, CONFIRMED))
                .await;
            assert!(stale.unwrap_err().is_invalid_code());
            let factor = taylor
                .mfa()
                .confirm(&code_at(&second.secret, CONFIRMED))
                .await;
            assert_eq!(factor.unwrap(), Factor::Totp);

            let again = taylor.mfa().enable_totp().await.err().unwrap();
            assert!(again.is_already_enabled(), "{again}");
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_app_passes_the_challenge_once_per_code() {
    let cluster = servers(2).await;
    let (taylor, secret) = enrolled(&cluster, CONFIRMED).await;
    cluster.travel_to(LATER);

    let code = code_at(&secret, LATER);
    assert_eq!(challenge(&cluster.apps[1], &taylor, &code).await, "Totp");
    assert_eq!(
        challenge(&cluster.apps[0], &taylor, &code).await,
        "invalid_code"
    );
    // The code `confirm` took is still within the window, and spent.
    let confirmed = code_at(&secret, CONFIRMED);
    assert_eq!(
        challenge(&cluster.apps[1], &taylor, &confirmed).await,
        "invalid_code"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_passes_within_the_window_and_not_past_it() {
    let cluster = servers(1).await;
    let (taylor, secret) = enrolled(&cluster, CONFIRMED).await;
    let app = cluster.app();
    cluster.travel_to("2026-12-13T09:35:00Z");

    // The last step of `MFA_TOTP_WINDOW`'s one, as the app shows it.
    let last = code_at(&secret, "2026-12-13T09:34:30Z");
    let spaced = format!("{} {}", &last[..3], &last[3..]);
    assert_eq!(challenge(app, &taylor, &spaced).await, "Totp");
    for outside in ["2026-12-13T09:34:00Z", "2026-12-13T09:36:00Z"] {
        let code = code_at(&secret, outside);
        assert_eq!(challenge(app, &taylor, &code).await, "invalid_code");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_servers_pass_one_code_once() {
    let cluster = servers(10).await;
    let (taylor, secret) = enrolled(&cluster, CONFIRMED).await;
    cluster.travel_to(LATER);
    let code = code_at(&secret, LATER);

    let apps = cluster.apps.clone();
    let answers = cluster
        .race(10, |i| {
            let (app, taylor, code) = (apps[i].clone(), taylor.clone(), code.clone());
            Box::pin(async move { challenge(&app, &taylor, &code).await })
        })
        .await;
    assert_eq!(
        answers.iter().filter(|a| *a == "Totp").count(),
        1,
        "{answers:?}"
    );
    assert_eq!(answers.iter().filter(|a| *a == "invalid_code").count(), 9);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_secret_works_after_a_key_rotation() {
    let cluster = rotated().await;
    let (taylor, secret) = enrolled(&cluster, CONFIRMED).await;
    cluster.travel_to(LATER);

    let code = code_at(&secret, LATER);
    assert_eq!(challenge(&cluster.apps[1], &taylor, &code).await, "Totp");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_secret_confirms_in_the_step_the_old_one_was_spent() {
    let cluster = servers(2).await;
    let (taylor, _) = enrolled(&cluster, CONFIRMED).await;
    let new = cluster
        .on(0, async || {
            taylor.mfa().disable(Factor::Totp).await.unwrap();
            taylor.mfa().enable_totp().await.unwrap().secret
        })
        .await;

    let code = code_at(&new, CONFIRMED);
    let confirmed = cluster
        .on(1, async || taylor.mfa().confirm(&code).await)
        .await;
    assert_eq!(confirmed.unwrap(), Factor::Totp);
    assert_eq!(
        challenge(&cluster.apps[0], &taylor, &code).await,
        "invalid_code"
    );
}
