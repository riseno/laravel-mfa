//! `mfa:prune`: each row goes once it can't refuse or let anything through, and not a second
//! sooner.

mod common;

use common::{cluster, user};
use laravel::db::{self, values};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_mfa::{EmailCode, Factor, MfaRequirement, RememberedDevice, UsedCode};
#[cfg(feature = "organization")]
use laravel_mfa::{MfaServiceProvider, Requirement};

/// When the command runs.
const NOW: &str = "2026-12-13T12:00:00Z";

fn at(time: &str) -> Timestamp {
    time.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prune_deletes_only_what_is_old_enough() {
    let cluster = cluster(1).await;
    let (taylor, abigail) = cluster
        .on(0, async || (user("Taylor").await, user("Abigail").await))
        .await;
    let ids = [taylor.id, abigail.id].map(|id| i64::try_from(id).unwrap());

    // Spent the second before each cutoff, and at it: a TOTP step two minutes back with
    // `MFA_TOTP_WINDOW=1`, an email code `MFA_EMAIL_CODE_MINUTES=10` back, and a passkey answer
    // `SESSION_LIFETIME=120` minutes back.
    for (factor, cutoff, kept) in [
        (Factor::Totp, "2026-12-13T11:58:00Z", "2026-12-13T11:58:01Z"),
        (
            Factor::Email,
            "2026-12-13T11:50:00Z",
            "2026-12-13T11:50:01Z",
        ),
        (
            Factor::Passkey,
            "2026-12-13T10:00:00Z",
            "2026-12-13T10:00:01Z",
        ),
    ] {
        for (code, time) in [("pruned", cutoff), ("kept", kept)] {
            cluster.travel_to(time);
            let spent = cluster.on(0, async || {
                UsedCode::spend("user", ids[0], factor, code).await
            });
            assert!(spent.await.unwrap());
        }
    }
    cluster.travel_to(NOW);
    cluster
        .on(0, async || {
            for (user_id, expires_at) in ids.into_iter().zip([NOW, "2026-12-13T12:00:01Z"]) {
                db::table("mfa_email_codes")
                    .insert(values! {
                        user_type: "user",
                        user_id: user_id,
                        code_hash: "digest",
                        expires_at: at(expires_at),
                        created_at: at("2026-12-13T11:50:00Z"),
                    })
                    .await
                    .unwrap();
                db::table("mfa_remembered_devices")
                    .insert(values! {
                        user_type: "user",
                        user_id: user_id,
                        token_hash: format!("token {user_id}"),
                        name: "Safari on macOS",
                        ip: "127.0.0.1",
                        expires_at: at(expires_at),
                        created_at: at("2026-11-13T12:00:00Z"),
                    })
                    .await
                    .unwrap();
            }
            // A grace that started long ago still counts from then.
            db::table("mfa_requirements")
                .insert(values! {
                    user_type: "user",
                    user_id: ids[0],
                    required_at: at("2026-01-01T00:00:00Z"),
                    created_at: at("2026-01-01T00:00:00Z"),
                    updated_at: at("2026-01-01T00:00:00Z"),
                })
                .await
                .unwrap();
        })
        .await;

    cluster
        .app()
        .command("mfa:prune")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Pruned 3 used codes, 1 email codes, 1 remembered devices and 0 requirements.",
        );
    cluster
        .on(0, async || {
            let codes = UsedCode::query().get().await.unwrap();
            assert!(codes.iter().all(|code| code.code == "kept"), "{codes:?}");
            assert_eq!(codes.len(), 3);
            let emails = EmailCode::query().get().await.unwrap();
            assert_eq!(emails.len(), 1);
            assert_eq!(emails[0].user_id, ids[1]);
            let devices = RememberedDevice::query().get().await.unwrap();
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].user_id, ids[1]);
            let requirements = db::table("mfa_requirements").count().await.unwrap();
            assert_eq!(requirements, 1);
        })
        .await;

    cluster
        .app()
        .command("schedule:list --json")
        .await
        .assert_successful()
        .assert_output_contains("mfa:prune");
}

/// A requirement is stale once its user is gone: the grace it starts can't apply to anyone. Another
/// user type's rows aren't this application's to judge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prune_deletes_the_requirements_of_users_who_are_gone() {
    let cluster = cluster(1).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let taylor = i64::try_from(taylor.id).unwrap();
    cluster
        .on(0, async || {
            for (user_type, user_id) in [("user", taylor), ("user", 999), ("operator", 999)] {
                require(user_type, user_id, 0).await;
            }
        })
        .await;

    cluster.app().command("mfa:prune").await.assert_successful();

    let left = cluster.on(0, async || requirements().await).await;
    assert_eq!(
        left,
        [
            ("operator".to_owned(), 999, 0),
            ("user".to_owned(), taylor, 0)
        ]
    );
}

#[cfg(feature = "organization")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prune_deletes_the_requirements_of_purged_organizations() {
    let cluster = common::cluster_of(
        1,
        MfaServiceProvider::new().require(Requirement::Organizations),
    )
    .await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let taylor = i64::try_from(taylor.id).unwrap();
    cluster
        .on(0, async || {
            let connection = db::default_connection().unwrap();
            for sql in [
                "CREATE TABLE organizations (id BIGINT PRIMARY KEY)",
                "INSERT INTO organizations (id) VALUES (1)",
            ] {
                connection.query(sql).statement().await.unwrap();
            }
            require("user", taylor, 1).await;
            require("user", taylor, 2).await;
        })
        .await;

    cluster.app().command("mfa:prune").await.assert_successful();

    let left = cluster.on(0, async || requirements().await).await;
    assert_eq!(left, [("user".to_owned(), taylor, 1)]);
}

async fn require(user_type: &str, user_id: i64, organization_id: i64) {
    let now = laravel::now().timestamp();
    db::table("mfa_requirements")
        .insert(values! {
            user_type: user_type,
            user_id: user_id,
            organization_id: organization_id,
            required_at: now,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
}

async fn requirements() -> Vec<(String, i64, i64)> {
    let mut rows: Vec<_> = MfaRequirement::query()
        .get()
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.user_type, row.user_id, row.organization_id))
        .collect();
    rows.sort();
    rows
}
