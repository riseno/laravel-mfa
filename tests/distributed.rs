//! Servers at once on one user's codes: each code passes once, whichever servers try it.

mod common;

use common::{cluster, user};
use laravel_mfa::{Factor, UsedCode};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_servers_spend_one_code_once() {
    let cluster = cluster(10).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    let user_id = i64::try_from(taylor.id).unwrap();

    // The same TOTP step, given to every server twice over, all at once...
    let spent = cluster
        .race(20, |_| {
            Box::pin(async move { UsedCode::spend(user_id, Factor::Totp, "59000001").await })
        })
        .await;
    let spent: Vec<bool> = spent.into_iter().map(Result::unwrap).collect();
    assert_eq!(spent.iter().filter(|&&won| won).count(), 1, "{spent:?}");

    cluster
        .on(3, async || {
            let rows = UsedCode::query()
                .filter(UsedCode::user_id.eq(user_id))
                .count()
                .await
                .unwrap();
            assert_eq!(rows, 1);
            // ...and an email code's digest is a code of its own, even with the same text.
            assert!(
                UsedCode::spend(user_id, Factor::Email, "59000001")
                    .await
                    .unwrap()
            );
        })
        .await;
}
