//! Passkeys, with a software authenticator: one answer passes the challenge once across servers,
//! a cloned authenticator's older counter is refused, and a passkey signs in without a password.
//! The servers keep sessions in cookies, so a ceremony started on one finishes on another, and a
//! replayed request carries the same state to every server.

#![cfg(feature = "passkeys")]

mod common;

use common::{Cluster, User, application, cluster_with, user};
use laravel::auth::Auth;
use laravel::http::Json;
use laravel::model::Users;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel_mfa::{Factor, HasMfa, Mfa, MfaServiceProvider, RequireMfa};
use serde_json::{Value, json};
use webauthn_authenticator_rs::prelude::*;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

async fn passkey_options(auth: Auth<User>) -> laravel::Result<Json<Value>> {
    let user = auth.user().await?.expect("signed in");
    Ok(Json(user.mfa().passkey_options().await?))
}

async fn add_passkey(auth: Auth<User>, Json(credential): Json<Value>) -> laravel::Result<()> {
    let user = auth.user().await?.expect("signed in");
    user.mfa().add_passkey("MacBook", credential).await?;
    Ok(())
}

async fn challenge_options(auth: Auth<User>) -> laravel::Result<Json<Value>> {
    Ok(Json(Mfa::challenge_options(&auth).await?))
}

async fn challenge(auth: Auth<User>, Json(credential): Json<Value>) -> laravel::Result<()> {
    Mfa::challenge_passkey(&auth, credential).await?;
    Ok(())
}

async fn login_options() -> laravel::Result<Json<Value>> {
    Ok(Json(Mfa::login_options().await?))
}

async fn login(auth: Auth<User>, Json(credential): Json<Value>) -> laravel::Result<Json<Value>> {
    let user = Mfa::login(&auth, credential).await?;
    Ok(Json(json!({ "id": user.id })))
}

async fn dashboard() -> &'static str {
    "Dashboard"
}

/// `n` servers with cookie sessions and the routes an app would have.
async fn servers(n: usize) -> Cluster {
    cluster_with(n, |url, _| {
        application(url)
            .with_env("SESSION_DRIVER", "cookie")
            .with_auth(|auth, _| {
                auth.session::<Users<User>>();
            })
            .with_providers(|providers| {
                providers.add(MfaServiceProvider::<User>::new());
            })
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.post("/passkeys/options", passkey_options);
                    route.post("/passkeys", add_passkey);
                    route.post("/challenge/options", challenge_options);
                    route.post("/challenge", challenge);
                    route.post("/login/options", login_options);
                    route.post("/login", login);
                    route.get("/dashboard", dashboard).middleware(RequireMfa);
                });
            })
    })
    .await
}

fn post(cluster: &Cluster, i: usize, uri: &str) -> TestRequest {
    cluster.apps[i % cluster.apps.len()]
        .post(uri)
        .header("Sec-Fetch-Site", "same-origin")
}

fn origin() -> Url {
    Url::parse("http://localhost").unwrap()
}

/// Add a passkey on `key` for `taylor`, from options made on another server, and return the
/// options and the credential, as JSON.
async fn register(cluster: &Cluster, taylor: &User, key: &mut SoftPasskey) -> (Value, Value) {
    let options = post(cluster, 0, "/passkeys/options")
        .acting_as(taylor)
        .await;
    let made = key
        .do_registration(origin(), serde_json::from_value(options.json()).unwrap())
        .unwrap();
    post(cluster, 1, "/passkeys")
        .acting_as(taylor)
        .with_cookies_from(&options)
        .json(&made)
        .await
        .assert_successful();
    (options.json(), serde_json::to_value(made).unwrap())
}

/// `key`'s answer to the challenge options made on server `i`, and the response with them.
async fn answer(
    cluster: &Cluster,
    i: usize,
    taylor: &User,
    key: &mut SoftPasskey,
) -> (TestResponse, PublicKeyCredential) {
    let options = post(cluster, i, "/challenge/options")
        .acting_as(taylor)
        .await;
    let answer = key
        .do_authentication(origin(), serde_json::from_value(options.json()).unwrap())
        .unwrap();
    (options, answer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_passes_the_challenge_once_across_ten_servers() {
    let cluster = servers(10).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let mut key = SoftPasskey::new(true);
    register(&cluster, &taylor, &mut key).await;
    let factors = cluster.on(0, async || taylor.mfa().factors().await);
    assert_eq!(factors.await.unwrap(), [Factor::Passkey]);

    let (options, credential) = answer(&cluster, 2, &taylor, &mut key).await;
    let responses = cluster
        .race(20, |i| {
            let request = post(&cluster, i, "/challenge")
                .acting_as(&taylor)
                .with_cookies_from(&options)
                .json(&credential);
            Box::pin(async move { request.await })
        })
        .await;
    let passed: Vec<_> = responses
        .iter()
        .filter(|response| response.status().is_success())
        .collect();
    assert_eq!(passed.len(), 1);
    cluster.apps[3]
        .get("/dashboard")
        .acting_as(&taylor)
        .with_cookies_from(passed[0])
        .await
        .assert_ok();

    // A clone answers two challenges; the newer counter lands first, so the older is a replay.
    let (older_options, older) = answer(&cluster, 4, &taylor, &mut key).await;
    let (newer_options, newer) = answer(&cluster, 5, &taylor, &mut key).await;
    post(&cluster, 6, "/challenge")
        .acting_as(&taylor)
        .with_cookies_from(&newer_options)
        .json(&newer)
        .await
        .assert_successful();
    post(&cluster, 7, "/challenge")
        .acting_as(&taylor)
        .with_cookies_from(&older_options)
        .json(&older)
        .await
        .assert_status(422);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_signs_in_and_removing_the_last_turns_passkeys_off() {
    let cluster = servers(2).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let mut key = SoftPasskey::new(true);
    let (registration, credential) = register(&cluster, &taylor, &mut key).await;

    // The soft authenticator keeps no discoverable credentials, so the test names its own and
    // gives the user handle a phone would.
    let options = post(&cluster, 0, "/login/options").await;
    let mut request = options.json();
    request["publicKey"]["allowCredentials"] =
        json!([{ "type": "public-key", "id": credential["id"] }]);
    let answer = key
        .do_authentication(origin(), serde_json::from_value(request).unwrap())
        .unwrap();
    let mut answer = serde_json::to_value(answer).unwrap();
    answer["response"]["userHandle"] = registration["publicKey"]["user"]["id"].clone();

    let signed_in = post(&cluster, 1, "/login")
        .with_cookies_from(&options)
        .json(&answer)
        .await;
    signed_in.assert_ok();
    assert_eq!(signed_in.json()["id"], taylor.id);
    cluster.apps[0]
        .get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok();
    post(&cluster, 0, "/login")
        .with_cookies_from(&options)
        .json(&answer)
        .await
        .assert_status(422);

    cluster
        .on(0, async || {
            let passkeys = taylor.mfa().passkeys().await.unwrap();
            assert_eq!(passkeys.len(), 1);
            taylor.mfa().remove_passkey(passkeys[0].id).await.unwrap();
            assert!(taylor.mfa().factors().await.unwrap().is_empty());
        })
        .await;
}
