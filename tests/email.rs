//! Email codes: one passes once across servers, an expired or replaced one fails, and none is sent
//! for the challenge before the factor is confirmed. A code is mailed once its row commits.

mod common;

use common::{Cluster, User, application, cluster, cluster_with, error, user};
use laravel::auth::Auth;
use laravel::db;
use laravel::http::Json;
use laravel::mail;
use laravel::testing::prelude::*;
use laravel_mfa::{EmailCodeMail, Error, Factor, HasMfa, Mfa, MfaServiceProvider};

#[laravel::input]
struct Form {
    code: String,
}

async fn send_code(auth: Auth<User>) -> laravel::Result<()> {
    Mfa::send_email_code(&auth).await
}

async fn challenge(auth: Auth<User>, Json(form): Json<Form>) -> laravel::Result<()> {
    Mfa::challenge(&auth, &form.code).await?;
    Ok(())
}

/// `n` servers with the provider and the two routes an app would have.
async fn servers(n: usize) -> Cluster {
    cluster_with(n, |url, _| {
        application(url)
            .with_providers(|providers| {
                providers.add(MfaServiceProvider::<User>::new());
            })
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.post("/email-code", send_code);
                    route.post("/challenge", challenge);
                });
            })
    })
    .await
}

/// The code `work` mailed, on server `i`.
async fn mailed(cluster: &Cluster, i: usize, work: impl AsyncFnOnce()) -> String {
    cluster
        .on(i, async || {
            let mail = mail::fake();
            work().await;
            let sent = mail.sent::<EmailCodeMail>();
            sent.last()
                .expect("a code was mailed")
                .mailable()
                .code
                .clone()
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_email_code_passes_once_across_ten_servers() {
    let cluster = servers(10).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let ask = |i: usize| {
        cluster.apps[i]
            .post("/email-code")
            .acting_as(&taylor)
            .header("Sec-Fetch-Site", "same-origin")
    };
    ask(0).await.assert_status(422);

    let code = mailed(&cluster, 0, async || {
        taylor.mfa().enable_email().await.unwrap();
    })
    .await;
    assert_eq!(code.len(), 6);
    let confirmed = cluster.on(0, async || taylor.mfa().confirm(&code).await);
    assert_eq!(confirmed.await.unwrap(), Factor::Email);

    let code = mailed(&cluster, 1, async || {
        ask(1).await.assert_successful();
    })
    .await;
    let passed = cluster
        .race(20, |i| {
            let request = cluster.apps[i % 10]
                .post("/challenge")
                .acting_as(&taylor)
                .header("Sec-Fetch-Site", "same-origin")
                .json(serde_json::json!({ "code": code }));
            Box::pin(async move { request.await.status().is_success() })
        })
        .await;
    assert_eq!(passed.iter().filter(|&&ok| ok).count(), 1, "{passed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_code_and_a_replaced_code_fail() {
    let cluster = servers(1).await;
    cluster.travel_to("2026-12-13T09:00:00Z");
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let send = || {
        mailed(&cluster, 0, async || {
            taylor.mfa().enable_email().await.unwrap()
        })
    };
    let confirm = async |code: &str| {
        cluster
            .on(0, async || taylor.mfa().confirm(code).await)
            .await
    };

    let replaced = send().await;
    let expired = send().await;
    assert_eq!(
        error(&confirm(&replaced).await.unwrap_err()),
        Error::InvalidCode
    );

    cluster.travel_to("2026-12-13T09:10:01Z");
    assert_eq!(
        error(&confirm(&expired).await.unwrap_err()),
        Error::ExpiredCode
    );
    let fresh = send().await;
    assert_eq!(confirm(&fresh).await.unwrap(), Factor::Email);

    let post = |uri: &'static str| {
        cluster
            .app()
            .post(uri)
            .acting_as(&taylor)
            .header("Sec-Fetch-Site", "same-origin")
    };
    let code = mailed(&cluster, 0, async || {
        post("/email-code").await.assert_successful();
    })
    .await;
    cluster.travel_to("2026-12-13T09:20:02Z");
    let refused = post("/challenge")
        .header("accept", "application/json")
        .json(serde_json::json!({ "code": code }))
        .await;
    refused.assert_status(422);
    assert_eq!(
        refused.json()["message"],
        "That code has expired. Request a new one."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn email_codes_not_yet_confirmed_send_no_challenge_code() {
    let cluster = servers(1).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let enabled = mailed(&cluster, 0, async || {
        taylor.mfa().enable_email().await.unwrap();
    })
    .await;

    cluster
        .app()
        .post("/email-code")
        .acting_as(&taylor)
        .header("Sec-Fetch-Site", "same-origin")
        .await
        .assert_status(422);
    let confirmed = cluster.on(0, async || taylor.mfa().confirm(&enabled).await);
    assert_eq!(confirmed.await.unwrap(), Factor::Email);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_from_a_rolled_back_transaction_is_never_mailed() {
    let cluster = cluster(1).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let sent = cluster
        .on(0, async || {
            let mail = mail::fake();
            let rolled_back = db::transaction(async |_| {
                taylor.mfa().enable_email().await?;
                Err::<(), _>(laravel::Error::msg("the rest of the form failed"))
            });
            assert!(rolled_back.await.is_err());
            mail.sent::<EmailCodeMail>().len()
        })
        .await;
    assert_eq!(sent, 0);
}
