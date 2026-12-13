//! Recovery codes: ten, each through the challenge once, and replaced all at once.

mod challenge;
mod common;

use challenge::{challenge, enrolled, rotated, servers};
use laravel_mfa::RecoveryCode;
use laravel_mfa::prelude::*;

const CONFIRMED: &str = "2026-12-13T09:30:00Z";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_codes_replace_the_old_ones() {
    let cluster = servers(1).await;
    let (taylor, _) = enrolled(&cluster, CONFIRMED).await;
    let app = cluster.app();

    let (old, codes) = cluster
        .on(0, async || {
            let old = taylor.mfa().generate_recovery_codes().await.unwrap();
            let codes = taylor.mfa().generate_recovery_codes().await.unwrap();
            assert_eq!(taylor.mfa().recovery_codes_left().await.unwrap(), 10);
            (old, codes)
        })
        .await;
    assert_eq!(codes.len(), 10);
    for code in &codes {
        let (left, right) = code.split_once('-').unwrap();
        assert!(left.len() == 5 && right.len() == 5, "{code}");
        assert!(
            code.chars()
                .all(|c| c == '-' || c.is_ascii_uppercase() || c.is_ascii_digit())
        );
    }

    assert_eq!(challenge(app, &taylor, &old[0]).await, "invalid_code");
    let typed = format!(" {} ", codes[0].to_lowercase());
    assert_eq!(challenge(app, &taylor, &typed).await, "RecoveryCode");
    assert_eq!(challenge(app, &taylor, &codes[0]).await, "invalid_code");
    let left = cluster.on(0, async || taylor.mfa().recovery_codes_left().await);
    assert_eq!(left.await.unwrap(), 9);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_servers_pass_one_code_once() {
    let cluster = servers(10).await;
    let (taylor, _) = enrolled(&cluster, CONFIRMED).await;
    let codes = cluster.on(0, async || taylor.mfa().generate_recovery_codes().await);
    let code = codes.await.unwrap().remove(0);

    let apps = cluster.apps.clone();
    let answers = cluster
        .race(10, |i| {
            let (app, taylor, code) = (apps[i].clone(), taylor.clone(), code.clone());
            Box::pin(async move { challenge(&app, &taylor, &code).await })
        })
        .await;
    assert_eq!(
        answers.iter().filter(|a| *a == "RecoveryCode").count(),
        1,
        "{answers:?}"
    );
    assert_eq!(answers.iter().filter(|a| *a == "invalid_code").count(), 9);
    let left = cluster.on(5, async || taylor.mfa().recovery_codes_left().await);
    assert_eq!(left.await.unwrap(), 9);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_servers_generating_at_once_leave_one_set() {
    let cluster = servers(10).await;
    let taylor = cluster.on(0, async || common::user("Taylor").await).await;

    let generated = cluster
        .race(10, |_| {
            let taylor = taylor.clone();
            Box::pin(async move { taylor.mfa().generate_recovery_codes().await })
        })
        .await;
    for codes in generated {
        codes.unwrap();
    }
    let rows = cluster.on(3, async || RecoveryCode::query().count().await);
    assert_eq!(rows.await.unwrap(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_codes_work_after_a_key_rotation() {
    let cluster = rotated().await;
    let (taylor, _) = enrolled(&cluster, CONFIRMED).await;
    let codes = cluster.on(0, async || taylor.mfa().generate_recovery_codes().await);
    let code = codes.await.unwrap().remove(0);

    assert_eq!(
        challenge(&cluster.apps[1], &taylor, &code).await,
        "RecoveryCode"
    );
}
