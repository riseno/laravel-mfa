//! Two user types in one database: a user and an operator with the same id share no secret,
//! code, device, requirement or pass. And the upgrade from 0.3, whose rows have no user type.

mod common;
mod routes;

use laravel::db::{self, values};
use laravel::mail;
use laravel::testing::prelude::*;
use laravel_mfa::prelude::*;
use laravel_mfa::{MfaRequirement, RecoveryCode};

use common::{Cluster, Operator, User, operator, user};
use routes::{enable, id, passed};

laravel::db::migrations!(fn schema_0_3 = "tests/upgrade");

async fn page() -> &'static str {
    "ok"
}

/// The users' application and the operators', each with its own provider, on one database.
async fn two_apps() -> Cluster {
    common::cluster_with(2, |url, i| {
        let app = common::application(url).with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/dashboard", page).middleware(RequireMfa);
            });
        });
        app.with_providers(move |providers| {
            if i == 0 {
                providers.add(MfaServiceProvider::<User>::new().require(Requirement::Everyone));
            } else {
                providers.add(MfaServiceProvider::<Operator>::new().require(Requirement::Everyone));
            }
        })
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_id_in_two_user_types_shares_nothing() {
    let cluster = two_apps().await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let admin = cluster.on(1, async || operator().await).await;
    assert_eq!(taylor.id, admin.id, "the test needs one id in two tables");

    let codes = cluster
        .on(0, async || {
            enable(&taylor).await;
            taylor.mfa().generate_recovery_codes().await.unwrap()
        })
        .await;

    cluster
        .on(1, async || {
            assert!(!admin.mfa().enabled().await.unwrap());
            assert_eq!(admin.mfa().recovery_codes_left().await.unwrap(), 0);
            admin.mfa().generate_recovery_codes().await.unwrap();
            admin.mfa().disable(Factor::RecoveryCode).await.unwrap();
        })
        .await;
    let left = cluster.on(0, async || taylor.mfa().recovery_codes_left().await);
    assert_eq!(left.await.unwrap(), u64::try_from(codes.len()).unwrap());

    // The user's pass in a session is not the operator's.
    let now = cluster.on(0, async || laravel::now().timestamp()).await;
    cluster
        .on(1, async || admin.mfa().enable_email().await.unwrap())
        .await;
    cluster
        .on(1, async || {
            db::table("mfa_factors")
                .filter(db::col("factor").eq("email"))
                .update(values! { confirmed_at: now })
                .await
                .unwrap();
        })
        .await;
    cluster.apps[1]
        .get("/dashboard")
        .acting_as(&admin)
        .with_session(passed(&taylor, now))
        .await
        .assert_redirect_to("/two-factor-challenge");

    // Each type's grace is its own.
    let third = cluster.on(0, async || user("Abigail").await).await;
    let second = cluster.on(1, async || operator().await).await;
    cluster.apps[0]
        .get("/dashboard")
        .acting_as(&third)
        .await
        .assert_ok();
    cluster.apps[1]
        .get("/dashboard")
        .acting_as(&second)
        .await
        .assert_ok();
    cluster
        .on(0, async || {
            assert_eq!(id(&third), i64::try_from(second.id).unwrap());
            let rows = MfaRequirement::query()
                .filter(MfaRequirement::user_id.eq(id(&third)))
                .count()
                .await
                .unwrap();
            assert_eq!(rows, 2);
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rows_from_0_3_belong_to_the_providers_users_after_the_upgrade() {
    // The database as 0.3 left it: its one migration, and rows without a user type.
    let cluster = common::cluster_with(2, |url, i| {
        let app = common::application(url);
        if i == 0 {
            app.with_migrations(schema_0_3())
        } else {
            app.with_providers(|providers| {
                providers.add(MfaServiceProvider::<User>::new());
            })
        }
    })
    .await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    cluster
        .on(0, async || {
            let now = laravel::now().timestamp();
            db::table("mfa_factors")
                .insert(values! {
                    user_id: id(&taylor),
                    factor: "totp",
                    confirmed_at: now,
                    created_at: now,
                    updated_at: now,
                })
                .await
                .unwrap();
            db::table("mfa_recovery_codes")
                .insert(values! { user_id: id(&taylor), code_hash: "digest", created_at: now })
                .await
                .unwrap();
        })
        .await;

    cluster.apps[1]
        .command("migrate --force")
        .await
        .assert_successful();

    cluster
        .on(1, async || {
            assert!(taylor.mfa().enabled().await.unwrap());
            assert_eq!(taylor.mfa().recovery_codes_left().await.unwrap(), 1);
            let code = RecoveryCode::query().first_or_fail().await.unwrap();
            assert_eq!(code.user_type, "user");
            // The unique indexes now take the type: another type's same id gets its own rows.
            let now = laravel::now().timestamp();
            db::table("mfa_factors")
                .insert(values! {
                    user_type: "operator",
                    user_id: id(&taylor),
                    factor: "totp",
                    created_at: now,
                    updated_at: now,
                })
                .await
                .unwrap();
        })
        .await;
}

/// An application can use `user.mfa()` for a second type without a provider for it: its news must
/// not go to the provider's user with the same ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_types_events_mail_no_one() {
    let cluster = common::cluster_of(1, MfaServiceProvider::new().notify()).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let admin = cluster.on(0, async || operator().await).await;
    assert_eq!(taylor.id, admin.id);
    cluster
        .on(0, async || {
            let mail = mail::fake();
            laravel_mfa::testing::fake();
            admin.mfa().enable_totp().await.unwrap();
            admin.mfa().confirm("000000").await.unwrap();
            mail.assert_nothing_sent();
        })
        .await;
}
