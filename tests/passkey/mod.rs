//! Passkeys behind the routes an app would have, with a software authenticator to answer. The
//! servers keep sessions in cookies, so a ceremony started on one finishes on another, and a
//! replayed request carries the same state to every server.

#![allow(dead_code, reason = "each test file uses some of these")]

use laravel::auth::Auth;
use laravel::foundation::ApplicationBuilder;
use laravel::http::Json;
use laravel::model::Users;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel_mfa::{HasMfa, Mfa};
use serde_json::Value;
use webauthn_authenticator_rs::prelude::*;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use crate::common::{Cluster, User};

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

/// `app` with cookie sessions, a session guard, and the routes that add a passkey and pass the
/// challenge with one: `/passkeys/options`, `/passkeys`, `/challenge/options` and
/// `/challenge/passkey`.
pub fn with_passkeys(app: ApplicationBuilder) -> ApplicationBuilder {
    app.with_env("SESSION_DRIVER", "cookie")
        .with_auth(|auth, _| {
            auth.session::<Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/passkeys/options", passkey_options);
                route.post("/passkeys", add_passkey);
                route.post("/challenge/options", challenge_options);
                route.post("/challenge/passkey", challenge);
            });
        })
}

pub fn post(cluster: &Cluster, i: usize, uri: &str) -> TestRequest {
    cluster.apps[i % cluster.apps.len()]
        .post(uri)
        .header("Sec-Fetch-Site", "same-origin")
}

pub fn origin() -> Url {
    Url::parse("http://localhost").unwrap()
}

/// Add a passkey on `key` for `taylor`, from options made on another server, and return the
/// options and the credential, as JSON.
pub async fn register(cluster: &Cluster, taylor: &User, key: &mut SoftPasskey) -> (Value, Value) {
    register_on(cluster, [0, 1], taylor, key).await
}

/// [`register`], with the options from the first of `servers` and the passkey added on the other.
pub async fn register_on(
    cluster: &Cluster,
    servers: [usize; 2],
    taylor: &User,
    key: &mut SoftPasskey,
) -> (Value, Value) {
    let options = post(cluster, servers[0], "/passkeys/options")
        .acting_as(taylor)
        .await;
    let made = key
        .do_registration(origin(), serde_json::from_value(options.json()).unwrap())
        .unwrap();
    post(cluster, servers[1], "/passkeys")
        .acting_as(taylor)
        .with_cookies_from(&options)
        .json(&made)
        .await
        .assert_successful();
    (options.json(), serde_json::to_value(made).unwrap())
}

/// `key`'s answer to the challenge options made on server `i`, and the response with them.
pub async fn answer(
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
