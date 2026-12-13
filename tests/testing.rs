//! `laravel_mfa::testing`: the fake, under which every factor takes `"000000"`, its assertions,
//! and a session already through the challenge.

mod challenge;
mod common;
mod routes;

use std::panic::catch_unwind;

use challenge::{challenge, enrolled, servers};
use common::{User, application, cluster_with, user};
use laravel::testing::prelude::*;
use laravel_mfa::prelude::*;
use laravel_mfa::testing;

const CONFIRMED: &str = "2026-12-13T09:30:00Z";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_the_fake_000000_passes_every_factor_on_its_server_only() {
    let cluster = servers(2).await;
    let (taylor, _) = enrolled(&cluster, CONFIRMED).await;
    assert_eq!(
        challenge(cluster.app(), &taylor, "000000").await,
        "invalid_code"
    );

    cluster.on(0, async || testing::fake()).await;
    assert_eq!(challenge(cluster.app(), &taylor, "000000").await, "Totp");
    assert_eq!(
        challenge(&cluster.apps[1], &taylor, "000000").await,
        "invalid_code"
    );
    let confirmed = cluster.on(0, async || {
        taylor.mfa().enable_email().await.unwrap();
        taylor.mfa().confirm("000000").await
    });
    assert_eq!(confirmed.await.unwrap(), Factor::Email);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assert_challenge_passed_sees_a_real_code_too() {
    let cluster = servers(1).await;
    let (taylor, _) = enrolled(&cluster, CONFIRMED).await;
    let mfa = cluster.on(0, async || testing::fake()).await;
    let codes = cluster.on(0, async || taylor.mfa().generate_recovery_codes().await);
    let codes = codes.await.unwrap();
    assert!(catch_unwind(|| mfa.assert_challenge_passed(&taylor)).is_err());

    assert_eq!(
        challenge(cluster.app(), &taylor, &codes[0]).await,
        "RecoveryCode"
    );
    mfa.assert_challenge_passed(&taylor);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assert_email_code_sent_sees_whom_a_code_was_mailed_to() {
    let cluster = servers(1).await;
    let (mfa, taylor, abigail) = cluster
        .on(0, async || {
            let mfa = testing::fake();
            let taylor = user("Taylor").await;
            taylor.mfa().enable_email().await.unwrap();
            (mfa, taylor, user("Abigail").await)
        })
        .await;

    mfa.assert_email_code_sent(&taylor);
    assert!(catch_unwind(|| mfa.assert_email_code_sent(&abigail)).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pass_challenge_lets_the_user_past_require_mfa() {
    let cluster = routes::cluster(1, MfaServiceProvider::new()).await;
    let taylor = cluster
        .on(0, async || {
            let taylor = user("Taylor").await;
            routes::enable(&taylor).await;
            taylor
        })
        .await;
    let dashboard = || cluster.app().get("/dashboard").acting_as(&taylor);

    dashboard()
        .await
        .assert_redirect_to("/two-factor-challenge");
    dashboard()
        .with_session(testing::pass_challenge(&taylor))
        .await
        .assert_ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "APP_ENV is production")]
async fn the_fake_refuses_to_run_in_production() {
    let cluster = cluster_with(1, |url, _| {
        application(url)
            .with_env("APP_ENV", "production")
            .with_env("CACHE_STORE", "database")
            .with_providers(|providers| {
                providers.add(MfaServiceProvider::<User>::new());
            })
    })
    .await;
    cluster.on(0, async || testing::fake()).await;
}
