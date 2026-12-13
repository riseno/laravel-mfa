//! `RequireMfa::step_up()`: the challenge passed within `MFA_STEP_UP_MINUTES`, in this session.

mod common;
mod routes;

use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_mfa::prelude::*;

use common::user;
use routes::{cluster, enable, passed};

const START: &str = "2026-12-11T09:00:00Z";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_lets_the_user_through_for_fifteen_minutes() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    cluster.travel_to(START);
    let (taylor, abigail) = cluster
        .on(0, async || {
            let taylor = user("Taylor").await;
            enable(&taylor).await;
            (taylor, user("Abigail").await)
        })
        .await;
    let at: Timestamp = START.parse().unwrap();
    let account = || cluster.app().get("/account").acting_as(&taylor);

    account()
        .with_session(passed(&taylor, at))
        .await
        .assert_ok();
    cluster.travel_to("2026-12-11T09:15:00Z");
    account()
        .with_session(passed(&taylor, at))
        .await
        .assert_ok();

    cluster.travel_to("2026-12-11T09:15:01Z");
    account()
        .with_session(passed(&taylor, at))
        .await
        .assert_redirect_to("/two-factor-challenge");
    let refused = account()
        .with_session(passed(&taylor, at))
        .header("accept", "application/json")
        .await;
    refused.assert_status(403);
    assert_eq!(
        refused.json()["error"],
        "step_up_required",
        "{}",
        refused.json()
    );

    // Another user's pass in the session is theirs alone.
    let now = cluster.on(0, async || laravel::now().timestamp()).await;
    account()
        .with_session(passed(&abigail, now))
        .await
        .assert_redirect_to("/two-factor-challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_without_a_factor_goes_to_set_one_up() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;

    cluster
        .app()
        .get("/account")
        .acting_as(&taylor)
        .await
        .assert_redirect_to("/settings/two-factor");
}
