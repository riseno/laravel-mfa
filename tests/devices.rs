//! Remembered devices: the browser the challenge remembered skips it on `RequireMfa` until the
//! device expires or is forgotten, and is stored once however many servers it reaches at once.
//! Its `last_used_at` moves once a minute at most.

mod common;
mod routes;

use laravel::db::{self, values};
use laravel::event::{self, EventFake};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_mfa::prelude::*;
use laravel_mfa::{DeviceRemembered, RememberedDevice};
use serde_json::json;

use common::{Cluster, User, user};
use routes::{cluster, cluster_with, enable, id, passed};

const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 \
                      (KHTML, like Gecko) Version/18.1 Safari/605.1.15";

/// A user with a confirmed factor, who the middleware challenges.
async fn enabled(cluster: &Cluster, name: &str) -> User {
    cluster
        .on(0, async || {
            let user = user(name).await;
            enable(&user).await;
            user
        })
        .await
}

/// The response to the request after the challenge remembered `user`'s browser with `token`.
async fn remember(cluster: &Cluster, i: usize, user: &User, token: &str) -> TestResponse {
    let now = cluster.on(i, async || laravel::now().timestamp()).await;
    cluster.apps[i]
        .get("/dashboard")
        .acting_as(user)
        .header("user-agent", SAFARI)
        .with_session(passed(user, now))
        .with_session(
            json!({ "mfa.device": { "user_type": "user", "user_id": id(user), "token": token } }),
        )
        .await
}

/// `user`'s request from the browser with the device cookie `token`, and no pass in its session.
async fn visit(cluster: &Cluster, user: &User, token: &str) -> TestResponse {
    cluster
        .app()
        .get("/dashboard")
        .acting_as(user)
        .cookie("mfa_device", token)
        .await
}

async fn devices(cluster: &Cluster, user: &User) -> Vec<RememberedDevice> {
    cluster
        .on(0, async || user.mfa().devices().await.unwrap())
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remembered_browser_skips_the_challenge_until_it_expires() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    cluster.travel_to("2026-12-11T09:00:00Z");
    let taylor = enabled(&cluster, "Taylor").await;
    let events = cluster.on(0, async || event::fake()).await;

    let remembered = remember(&cluster, 0, &taylor, "first-token").await;
    remembered.assert_ok();
    assert_eq!(
        remembered.cookie("mfa_device").as_deref(),
        Some("first-token")
    );
    let device = devices(&cluster, &taylor).await.pop().unwrap();
    assert_eq!(device.name, "Safari on macOS");
    assert_eq!(device.ip, "127.0.0.1");
    assert_eq!(device.expires_at.to_string(), "2027-01-10T09:00:00Z");
    assert_eq!(device.last_used_at, None);
    let dispatched = events.dispatched::<DeviceRemembered>();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(
        (dispatched[0].user_id, dispatched[0].device_id),
        (id(&taylor), device.id)
    );

    let last_used = async |at: &str| {
        cluster.travel_to(at);
        visit(&cluster, &taylor, "first-token").await.assert_ok();
        let device = devices(&cluster, &taylor).await.pop().unwrap();
        device.last_used_at.unwrap().to_string()
    };
    assert_eq!(
        last_used("2026-12-20T09:00:00Z").await,
        "2026-12-20T09:00:00Z"
    );
    assert_eq!(
        last_used("2026-12-20T09:00:59Z").await,
        "2026-12-20T09:00:00Z"
    );
    assert_eq!(
        last_used("2026-12-20T09:01:00Z").await,
        "2026-12-20T09:01:00Z"
    );
    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_redirect_to("/two-factor-challenge");
    visit(&cluster, &taylor, "a-guess")
        .await
        .assert_redirect_to("/two-factor-challenge");

    cluster.travel_to("2027-01-10T09:00:00Z");
    visit(&cluster, &taylor, "first-token")
        .await
        .assert_redirect_to("/two-factor-challenge");
    assert!(devices(&cluster, &taylor).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remembered_browser_still_steps_up() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    let taylor = enabled(&cluster, "Taylor").await;
    remember(&cluster, 0, &taylor, "laptop").await.assert_ok();

    visit(&cluster, &taylor, "laptop").await.assert_ok();
    cluster
        .app()
        .get("/account")
        .acting_as(&taylor)
        .cookie("mfa_device", "laptop")
        .await
        .assert_redirect_to("/two-factor-challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgotten_browser_is_challenged_at_once() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    let (taylor, abigail) = (
        enabled(&cluster, "Taylor").await,
        enabled(&cluster, "Abigail").await,
    );
    for (user, token) in [
        (&taylor, "laptop"),
        (&taylor, "phone"),
        (&abigail, "abigails"),
    ] {
        remember(&cluster, 0, user, token).await.assert_ok();
    }
    // A device is its user's alone...
    visit(&cluster, &taylor, "abigails")
        .await
        .assert_redirect_to("/two-factor-challenge");
    let abigails = devices(&cluster, &abigail).await.pop().unwrap();
    let laptop = devices(&cluster, &taylor).await.pop().unwrap();
    cluster
        .on(0, async || {
            taylor.mfa().forget_device(abigails.id).await.unwrap();
            taylor.mfa().forget_device(laptop.id).await.unwrap();
        })
        .await;
    visit(&cluster, &abigail, "abigails").await.assert_ok();

    // ...and forgetting one, or all, challenges its browser on its next request.
    visit(&cluster, &taylor, "laptop")
        .await
        .assert_redirect_to("/two-factor-challenge");
    visit(&cluster, &taylor, "phone").await.assert_ok();
    let forgotten = cluster
        .on(0, async || taylor.mfa().forget_devices().await.unwrap())
        .await;
    assert_eq!(forgotten, 1);
    visit(&cluster, &taylor, "phone")
        .await
        .assert_redirect_to("/two-factor-challenge");
    assert_eq!(devices(&cluster, &abigail).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_doesnt_remember_devices_challenges_them() {
    let cluster = cluster_with(2, MfaServiceProvider::new(), |app, i| {
        app.with_env("MFA_REMEMBER_DAYS", if i == 0 { "30" } else { "0" })
    })
    .await;
    let taylor = enabled(&cluster, "Taylor").await;
    remember(&cluster, 0, &taylor, "laptop").await.assert_ok();

    visit(&cluster, &taylor, "laptop").await.assert_ok();
    cluster.apps[1]
        .get("/dashboard")
        .acting_as(&taylor)
        .cookie("mfa_device", "laptop")
        .await
        .assert_redirect_to("/two-factor-challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_servers_store_one_device_once() {
    let cluster = cluster(10, MfaServiceProvider::new()).await;
    let taylor = enabled(&cluster, "Taylor").await;
    let mut fakes: Vec<EventFake> = Vec::new();
    for i in 0..10 {
        fakes.push(cluster.on(i, async || event::fake()).await);
    }

    // The browser's requests right after the challenge, carrying the same session, all at once...
    let apps = cluster.apps.clone();
    let now = cluster.on(0, async || laravel::now().timestamp()).await;
    let cookies = cluster
        .race(10, |i| {
            let (app, taylor) = (apps[i].clone(), taylor.clone());
            Box::pin(async move {
                let response = app
                    .get("/dashboard")
                    .acting_as(&taylor)
                    .with_session(passed(&taylor, now))
                    .with_session(json!({ "mfa.device": {
                            "user_type": "user", "user_id": id(&taylor), "token": "laptop",
                        } }))
                    .await;
                response.assert_ok();
                response.cookie("mfa_device")
            })
        })
        .await;
    assert!(
        cookies
            .iter()
            .all(|cookie| cookie.as_deref() == Some("laptop")),
        "{cookies:?}"
    );

    // ...store one device and tell the listeners once.
    assert_eq!(devices(&cluster, &taylor).await.len(), 1);
    let told: usize = fakes
        .iter()
        .map(|fake| fake.dispatched::<DeviceRemembered>().len())
        .sum();
    assert_eq!(told, 1);
    visit(&cluster, &taylor, "laptop").await.assert_ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turning_off_the_last_factor_forgets_devices_and_recovery_codes() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    let taylor = enabled(&cluster, "Taylor").await;
    remember(&cluster, 0, &taylor, "laptop").await.assert_ok();
    let codes_left = async |off: Factor| {
        cluster
            .on(0, async || {
                taylor.mfa().disable(off).await.unwrap();
                taylor.mfa().recovery_codes_left().await.unwrap()
            })
            .await
    };
    cluster
        .on(0, async || {
            taylor.mfa().generate_recovery_codes().await.unwrap();
            let now = laravel::now().timestamp();
            db::table("mfa_factors")
                .insert(values! {
                    user_id: id(&taylor),
                    factor: "email",
                    confirmed_at: now,
                    created_at: now,
                    updated_at: now,
                })
                .await
                .unwrap();
        })
        .await;

    // With email codes still on, the recovery codes and the device stay...
    assert_eq!(codes_left(Factor::Totp).await, 10);
    visit(&cluster, &taylor, "laptop").await.assert_ok();

    // ...and with nothing on, they go, so they don't come back with the next factor.
    assert_eq!(codes_left(Factor::Email).await, 0);
    cluster.on(0, async || enable(&taylor).await).await;
    visit(&cluster, &taylor, "laptop")
        .await
        .assert_redirect_to("/two-factor-challenge");
}
