//! The challenge behind a route, as an app has it, and the codes an authenticator app shows.

#![allow(dead_code, reason = "each test file uses some of these")]

use laravel::Application;
use laravel::auth::Auth;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{Valid, Validate};
use laravel_mfa::prelude::*;
use serde::Deserialize;
use serde_json::json;
use totp_rs::{Builder, Secret};

use crate::common::{self, Cluster, User};

/// The key the second server of [`rotated`] encrypts with.
const NEW_KEY: &str = "base64:YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=";

/// `n` servers with the provider and `POST /challenge`.
pub async fn servers(n: usize) -> Cluster {
    common::cluster_with(n, |url, _| with_challenge(common::application(url))).await
}

/// Two servers, the second after a key rotation: a new `APP_KEY`, and the first's in
/// `APP_PREVIOUS_KEYS`.
pub async fn rotated() -> Cluster {
    let cluster = common::cluster_with(2, |url, i| {
        let app = with_challenge(common::application(url));
        if i == 0 {
            app
        } else {
            app.with_envs([("APP_KEY", NEW_KEY), ("APP_PREVIOUS_KEYS", common::APP_KEY)])
        }
    })
    .await;
    assert_ne!(
        cluster.apps[0].config().app.key,
        cluster.apps[1].config().app.key
    );
    cluster
}

fn with_challenge(app: ApplicationBuilder) -> ApplicationBuilder {
    app.with_providers(|providers| {
        providers.add(MfaServiceProvider::<User>::new());
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/challenge", challenge_route);
        });
    })
}

#[derive(Deserialize, Validate)]
#[validate(authenticated)]
pub struct Form {
    #[validate(required)]
    code: String,
}

/// The factor the code passed for, such as `Totp`, or the error's code, such as `invalid_code`.
pub async fn challenge_route(auth: Auth<User>, Valid(form): Valid<Form>) -> String {
    match Mfa::challenge(&auth, &form.code).await {
        Ok(factor) => format!("{factor:?}"),
        Err(error) => common::error(&error).code().to_owned(),
    }
}

/// What `app` answers `user`'s challenge with `code`.
pub async fn challenge(app: &Application, user: &User, code: &str) -> String {
    app.post("/challenge")
        .acting_as(user)
        .json(json!({ "code": code }))
        .await
        .text()
}

/// The code an authenticator app shows for `secret` at `time`.
pub fn code_at(secret: &str, time: &str) -> String {
    let time: Timestamp = time.parse().unwrap();
    Builder::new()
        .with_secret(Secret::try_from_base32(secret).unwrap())
        .build()
        .unwrap()
        .generate(time.as_second().cast_unsigned())
        .to_string()
}

/// A new user who confirmed an authenticator app at `time`, which the clock stays at, and its
/// secret.
pub async fn enrolled(cluster: &Cluster, time: &str) -> (User, String) {
    cluster.travel_to(time);
    cluster
        .on(0, async || {
            let taylor = common::user("Taylor").await;
            let setup = taylor.mfa().enable_totp().await.unwrap();
            let factor = taylor.mfa().confirm(&code_at(&setup.secret, time)).await;
            assert_eq!(factor.unwrap(), Factor::Totp);
            (taylor, setup.secret)
        })
        .await
}
