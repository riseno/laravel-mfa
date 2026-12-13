//! The setup pages, where a password alone mustn't change a user's factors: behind
//! `RequireMfa::setup()`, a user with a factor passes the challenge first, and one without
//! enrolls their first.

mod challenge;
mod common;
mod routes;

use laravel::auth::Auth;
use laravel::db::{self, values};
use laravel::http::Json;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_mfa::prelude::*;
use serde_json::{Value, json};

use challenge::code_at;
use common::{Cluster, User, user};
use routes::{id, passed};

const START: &str = "2026-12-11T09:00:00Z";

async fn enable_totp(auth: Auth<User>) -> laravel::Result<String> {
    let user = auth.user().await?.expect("signed in");
    Ok(user.mfa().enable_totp().await?.secret)
}

async fn confirm(auth: Auth<User>, Json(form): Json<Value>) -> laravel::Result<String> {
    let user = auth.user().await?.expect("signed in");
    let code = form["code"].as_str().unwrap_or_default();
    Ok(format!("{:?}", user.mfa().confirm(code).await?))
}

/// Two servers with cookie sessions, the pages, `/settings/two-factor` behind
/// `RequireMfa::setup()`, and `/unguarded/totp` and `/unguarded/totp/confirm` behind nothing but
/// sign-in, as an app that forgot the middleware has them.
async fn servers(provider: MfaServiceProvider<User>) -> Cluster {
    routes::cluster_with(2, provider, |app, _| {
        app.with_envs([("SESSION_DRIVER", "cookie"), ("MFA_GRACE_DAYS", "0")])
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route
                        .post("/settings/two-factor", enable_totp)
                        .middleware(RequireMfa::setup());
                    route.post("/unguarded/totp", enable_totp);
                    route.post("/unguarded/totp/confirm", confirm);
                });
            })
    })
    .await
}

/// A user with email codes on.
async fn emailed_user() -> User {
    let taylor = user("Taylor").await;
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
    taylor
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_with_a_factor_passes_the_challenge_before_changing_factors() {
    let cluster = servers(MfaServiceProvider::new()).await;
    cluster.travel_to(START);
    let taylor = cluster.on(0, async || emailed_user().await).await;
    let at: Timestamp = START.parse().unwrap();
    let setup = |i: usize| {
        cluster.apps[i]
            .post("/settings/two-factor")
            .acting_as(&taylor)
    };

    setup(0).await.assert_redirect_to("/two-factor-challenge");
    let refused = setup(1).header("accept", "application/json").await;
    refused.assert_status(403);
    assert_eq!(
        refused.json()["error"],
        "step_up_required",
        "{}",
        refused.json()
    );

    setup(1).with_session(passed(&taylor, at)).await.assert_ok();
    cluster.travel_to("2026-12-11T09:15:01Z");
    setup(0)
        .with_session(passed(&taylor, at))
        .await
        .assert_redirect_to("/two-factor-challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_who_must_enroll_reaches_the_setup_page() {
    let cluster = servers(MfaServiceProvider::new().require(Requirement::Everyone)).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_redirect_to("/settings/two-factor");
    cluster.apps[1]
        .post("/settings/two-factor")
        .acting_as(&taylor)
        .await
        .assert_ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirming_another_factor_does_not_pass_the_challenge() {
    let cluster = servers(MfaServiceProvider::new()).await;
    cluster.travel_to(START);
    let taylor = cluster.on(0, async || emailed_user().await).await;

    let secret = cluster.apps[0]
        .post("/unguarded/totp")
        .acting_as(&taylor)
        .await;
    secret.assert_ok();
    let confirmed = cluster.apps[1]
        .post("/unguarded/totp/confirm")
        .acting_as(&taylor)
        .with_cookies_from(&secret)
        .json(json!({ "code": code_at(&secret.text(), START) }))
        .await;
    assert_eq!(confirmed.text(), "Totp");

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .with_cookies_from(&confirmed)
        .await
        .assert_redirect_to("/two-factor-challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirming_the_first_factor_passes_the_challenge() {
    let cluster = servers(MfaServiceProvider::new()).await;
    cluster.travel_to(START);
    let taylor = cluster.on(0, async || user("Taylor").await).await;

    let secret = cluster.apps[0]
        .post("/settings/two-factor")
        .acting_as(&taylor)
        .await;
    let confirmed = cluster.apps[1]
        .post("/unguarded/totp/confirm")
        .acting_as(&taylor)
        .with_cookies_from(&secret)
        .json(json!({ "code": code_at(&secret.text(), START) }))
        .await;
    assert_eq!(confirmed.text(), "Totp");

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .with_cookies_from(&confirmed)
        .await
        .assert_ok();
}
