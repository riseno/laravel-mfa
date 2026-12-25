//! Passkeys, with a software authenticator: one answer passes the challenge once across servers,
//! a cloned authenticator's older counter is refused, a passkey signs in without a password, and
//! boot refuses an origin or RP ID that isn't one.
//! The servers keep sessions in cookies, so a ceremony started on one finishes on another, and a
//! replayed request carries the same state to every server.

#![cfg(feature = "passkeys")]

mod common;
mod passkey;

use common::{Cluster, User, application, cluster_with, user};
use laravel::auth::Auth;
use laravel::http::Json;
use laravel::testing::prelude::*;
use laravel_mfa::{Factor, HasMfa, Mfa, MfaServiceProvider, RequireMfa};
use passkey::{answer, origin, post, register, register_on, with_passkeys};
use serde_json::{Value, json};
use webauthn_authenticator_rs::prelude::*;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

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

/// `n` servers with the passkey routes, passwordless sign-in and a page behind `RequireMfa`.
async fn servers(n: usize) -> Cluster {
    cluster_with(n, |url, _| {
        with_passkeys(application(url))
            .with_providers(|providers| {
                providers.add(MfaServiceProvider::<User>::new());
            })
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.post("/login/options", login_options);
                    route.post("/login", login);
                    route.get("/dashboard", dashboard).middleware(RequireMfa);
                });
            })
    })
    .await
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
            let request = post(&cluster, i, "/challenge/passkey")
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
    post(&cluster, 6, "/challenge/passkey")
        .acting_as(&taylor)
        .with_cookies_from(&newer_options)
        .json(&newer)
        .await
        .assert_successful();
    post(&cluster, 7, "/challenge/passkey")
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
            taylor.mfa().generate_recovery_codes().await.unwrap();
            let passkeys = taylor.mfa().passkeys().await.unwrap();
            assert_eq!(passkeys.len(), 1);
            taylor.mfa().remove_passkey(passkeys[0].id).await.unwrap();
            assert!(taylor.mfa().factors().await.unwrap().is_empty());
            assert_eq!(taylor.mfa().recovery_codes_left().await.unwrap(), 0);
        })
        .await;
}

#[tokio::test]
async fn boot_refuses_an_origin_or_relying_party_that_isnt_one() {
    for (env, setting) in [
        (
            vec![("MFA_PASSKEY_ORIGIN", "example.com")],
            "MFA_PASSKEY_ORIGIN",
        ),
        (
            vec![
                ("MFA_PASSKEY_ORIGIN", "https://example.com"),
                ("MFA_PASSKEY_RP_ID", "evil.test"),
            ],
            "MFA_PASSKEY_RP_ID",
        ),
    ] {
        let app = application("sqlite::memory:")
            .with_envs(env)
            .with_providers(|providers| {
                providers.add(MfaServiceProvider::<User>::new());
            })
            .create();
        let error = app.boot().await.unwrap_err().to_string();
        assert!(error.contains(&format!(": {setting} is ")), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_longer_than_its_column_is_refused_not_cut() {
    let cluster = servers(1).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let error = cluster
        .on(0, async || {
            taylor
                .mfa()
                .add_passkey(&"a".repeat(256), json!({}))
                .await
                .unwrap_err()
        })
        .await;
    assert!(error.to_string().contains("at most 255 characters"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_the_last_passkey_while_adding_another_leaves_passkeys_on() {
    let cluster = servers(2).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    register(&cluster, &taylor, &mut SoftPasskey::new(true)).await;
    // Each round, one of the two starts a little later than the other, from the addition 3ms
    // late to the removal 0.5ms late, so their statements meet at each step.
    for offset in (-3000..500).step_by(5) {
        let old = cluster
            .on(0, async || taylor.mfa().passkeys().await.unwrap()[0].id)
            .await;
        let options = post(&cluster, 0, "/passkeys/options")
            .acting_as(&taylor)
            .await;
        let made = SoftPasskey::new(true)
            .do_registration(origin(), serde_json::from_value(options.json()).unwrap())
            .unwrap();
        let add = async {
            wait(-offset).await;
            post(&cluster, 1, "/passkeys")
                .acting_as(&taylor)
                .with_cookies_from(&options)
                .json(&made)
                .await
        };
        let remove = cluster.on(0, async || {
            wait(offset).await;
            taylor.mfa().remove_passkey(old).await.unwrap();
        });
        let (added, ()) = tokio::join!(add, remove);
        added.assert_successful();
        let factors = cluster
            .on(0, async || taylor.mfa().factors().await.unwrap())
            .await;
        assert_eq!(factors, [Factor::Passkey], "offset {offset}µs");
    }
}

/// Wait `micros` microseconds, or none when it's negative, closer than a timer would.
async fn wait(micros: i64) {
    let wait = std::time::Duration::from_micros(micros.max(0).unsigned_abs());
    let start = std::time::Instant::now();
    while start.elapsed() < wait {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rekeyed_passkey_outlives_the_old_key() {
    const NEW_KEY: &str = "base64:YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=";
    // Before the rotation, during it, and after it.
    let cluster = cluster_with(3, |url, i| {
        let app = with_passkeys(application(url)).with_providers(|providers| {
            providers.add(MfaServiceProvider::<User>::new());
        });
        match i {
            0 => app,
            1 => app.with_envs([("APP_KEY", NEW_KEY), ("APP_PREVIOUS_KEYS", common::APP_KEY)]),
            _ => app.with_envs([("APP_KEY", NEW_KEY)]),
        }
    })
    .await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let mut key = SoftPasskey::new(true);
    register_on(&cluster, [0, 0], &taylor, &mut key).await;

    cluster.apps[1]
        .command("mfa:rekey")
        .await
        .assert_successful()
        .assert_error_output_contains("re-keyed 1 passkeys");

    let (options, credential) = answer(&cluster, 2, &taylor, &mut key).await;
    post(&cluster, 2, "/challenge/passkey")
        .acting_as(&taylor)
        .with_cookies_from(&options)
        .json(&credential)
        .await
        .assert_successful();
}
