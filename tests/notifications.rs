//! The mails `.notify()` turns on: a factor turned on, and a recovery code used.

mod common;
mod routes;

use common::{Cluster, User, application, cluster_with, user};
use laravel::auth::Auth;
use laravel::http::Json;
use laravel::mail;
use laravel::testing::prelude::*;
use laravel_mfa::prelude::*;

#[laravel::input]
struct Form {
    code: String,
}

async fn challenge(auth: Auth<User>, Json(form): Json<Form>) -> laravel::Result<()> {
    Mfa::challenge(&auth, &form.code).await?;
    Ok(())
}

/// A server with `POST /challenge`, and the provider with `.notify()` when `notify` is set.
async fn server(notify: bool) -> Cluster {
    let provider = MfaServiceProvider::<User>::new();
    let provider = if notify { provider.notify() } else { provider };
    cluster_with(1, |url, _| {
        let provider = provider.clone();
        application(url)
            .with_providers(move |providers| {
                providers.add(provider);
            })
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.post("/challenge", challenge);
                });
            })
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turning_a_factor_on_is_mailed_with_notify() {
    for notify in [true, false] {
        let cluster = server(notify).await;
        cluster
            .on(0, async || {
                let mail = mail::fake();
                let taylor = user("Taylor").await;
                taylor.mfa().enable_email().await.unwrap();
                let code = mail.sent::<EmailCodeMail>()[0].mailable().code.clone();
                assert_eq!(taylor.mfa().confirm(&code).await.unwrap(), Factor::Email);
                if notify {
                    mail.assert_sent_where::<FactorEnabledMail>(|sent| {
                        sent.mailable().factor == Factor::Email
                            && sent.to()[0].email() == taylor.email
                            && sent.html().unwrap().contains("email codes")
                    });
                } else {
                    mail.assert_not_sent::<FactorEnabledMail>();
                }
            })
            .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn using_a_recovery_code_is_mailed_with_notify() {
    for notify in [true, false] {
        let cluster = server(notify).await;
        cluster
            .on(0, async || {
                let taylor = user("Taylor").await;
                routes::enable(&taylor).await;
                let codes = taylor.mfa().generate_recovery_codes().await.unwrap();
                let mail = mail::fake();
                cluster
                    .app()
                    .post("/challenge")
                    .acting_as(&taylor)
                    .json(serde_json::json!({ "code": codes[0] }))
                    .await
                    .assert_successful();
                if notify {
                    mail.assert_sent_times::<RecoveryCodeUsedMail>(1);
                    mail.assert_sent_where::<RecoveryCodeUsedMail>(|sent| {
                        sent.mailable().left == 9
                            && sent.to()[0].email() == taylor.email
                            && sent.html().unwrap().contains("Recovery codes left: 9")
                    });
                } else {
                    mail.assert_not_sent::<RecoveryCodeUsedMail>();
                }
            })
            .await;
    }
}
