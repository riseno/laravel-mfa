//! `Mfa::passed`: whether the request's challenge passed.

mod common;
mod routes;

use laravel::http::Request;
use laravel::testing::prelude::*;
use laravel_mfa::prelude::*;
use serde_json::json;

use common::user;
use routes::{enable, id, passed};

async fn check(request: Request) -> laravel::Result<String> {
    Ok(Mfa::passed(&request).await?.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passed_is_true_after_the_challenge_and_on_a_remembered_device() {
    let cluster = common::cluster_with(1, |url, _| {
        common::application(url)
            .with_providers(|providers| {
                providers.add(MfaServiceProvider::<common::User>::new());
            })
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.get("/passed", check);
                    route
                        .get("/dashboard", async || "ok")
                        .middleware(RequireMfa);
                });
            })
    })
    .await;
    let (taylor, abigail) = cluster
        .on(0, async || {
            let taylor = user("Taylor").await;
            enable(&taylor).await;
            (taylor, user("Abigail").await)
        })
        .await;
    let now = cluster.on(0, async || laravel::now().timestamp()).await;
    let app = cluster.app();

    assert_eq!(app.get("/passed").acting_as(&taylor).await.text(), "false");
    assert_eq!(app.get("/passed").acting_as(&abigail).await.text(), "false");
    let through = app
        .get("/passed")
        .acting_as(&taylor)
        .with_session(passed(&taylor, now))
        .await;
    assert_eq!(through.text(), "true");
    let others = app
        .get("/passed")
        .acting_as(&taylor)
        .with_session(passed(&abigail, now))
        .await;
    assert_eq!(others.text(), "false");

    let remembered = app
        .get("/dashboard")
        .acting_as(&taylor)
        .with_session(passed(&taylor, now))
        .with_session(json!({ "mfa.device": {
            "user_type": "user", "user_id": id(&taylor), "token": "token",
        } }))
        .await;
    let device = app
        .get("/passed")
        .acting_as(&taylor)
        .cookie("mfa_device", "token")
        .await;
    remembered.assert_ok();
    assert_eq!(device.text(), "true");
}
