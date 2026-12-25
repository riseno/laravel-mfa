//! `mfa:rekey`: after a rotation, what was made under the old key keeps working once
//! `APP_PREVIOUS_KEYS` no longer has it.

mod challenge;
mod common;
mod routes;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel_mfa::prelude::*;
use serde_json::json;

use challenge::{NEW_KEY, challenge, code_at, enrolled, with_challenge};
use common::{Cluster, User};
use routes::{id, passed};

const CONFIRMED: &str = "2026-12-11T09:00:00Z";
const LATER: &str = "2026-12-11T09:05:00Z";

async fn page() -> &'static str {
    "ok"
}

/// Three servers on one database: before the rotation, during it (the new key, and the old in
/// `APP_PREVIOUS_KEYS`), and after it (the new key alone).
async fn servers() -> Cluster {
    common::cluster_with(3, |url, i| {
        let app: ApplicationBuilder =
            with_challenge(common::application(url)).with_routing(|routing, _| {
                routing.web(|route| {
                    route.get("/dashboard", page).middleware(RequireMfa);
                });
            });
        match i {
            0 => app,
            1 => app.with_envs([("APP_KEY", NEW_KEY), ("APP_PREVIOUS_KEYS", common::APP_KEY)]),
            _ => app.with_envs([("APP_KEY", NEW_KEY)]),
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rekeyed_records_outlive_the_old_key() {
    let cluster = servers().await;
    let (taylor, secret) = enrolled(&cluster, CONFIRMED).await;
    let codes = cluster
        .on(0, async || taylor.mfa().generate_recovery_codes().await)
        .await
        .unwrap();
    let now = cluster.on(0, async || laravel::now().timestamp()).await;
    let remembered = cluster.apps[0]
        .get("/dashboard")
        .acting_as(&taylor)
        .with_session(passed(&taylor, now))
        .with_session(json!({ "mfa.device": {
            "user_type": "user", "user_id": id(&taylor), "token": "token",
        } }))
        .await;
    remembered.assert_ok();

    cluster.travel_to(LATER);
    let visit = |i: usize, from: &laravel::testing::TestResponse| {
        cluster.apps[i]
            .get("/dashboard")
            .acting_as(&taylor)
            .cookie("mfa_device", from.cookie("mfa_device").unwrap())
    };

    // Run twice, as an operator might: the second run finds nothing more to do.
    for _ in 0..2 {
        cluster.apps[1]
            .command("mfa:rekey")
            .await
            .assert_successful();
    }
    // A visit during the rotation sends the cookie again, under the new key.
    let refreshed = visit(1, &remembered).await;
    refreshed.assert_ok();
    assert_eq!(refreshed.cookie("mfa_device").as_deref(), Some("token"));

    visit(2, &refreshed).await.assert_ok();
    assert_eq!(
        challenge(&cluster.apps[2], &taylor, &codes[0]).await,
        "RecoveryCode"
    );
    assert_eq!(
        challenge(&cluster.apps[2], &taylor, &code_at(&secret, LATER)).await,
        "Totp"
    );
}

/// Without the command, retiring the old key voids them, which is what it's for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_rekey_the_codes_are_void() {
    let cluster = servers().await;
    // A TOTP factor without a secret: one whose secret can't be read fails the challenge itself.
    let taylor: User = cluster
        .on(0, async || {
            let taylor = common::user("Taylor").await;
            routes::enable(&taylor).await;
            taylor
        })
        .await;
    let codes = cluster
        .on(0, async || taylor.mfa().generate_recovery_codes().await)
        .await
        .unwrap();
    assert_eq!(
        challenge(&cluster.apps[2], &taylor, &codes[0]).await,
        "invalid_code"
    );
}
