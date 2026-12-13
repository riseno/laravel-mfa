//! Who must enroll: a user the requirement applies to goes to the setup page once its grace is
//! over, and the grace starts once, whichever servers see them first.

mod common;
mod routes;

use laravel::testing::prelude::*;
use laravel_mfa::MfaRequirement;
use laravel_mfa::prelude::*;

use common::user;
use routes::{cluster, cluster_with, id};

const START: &str = "2026-12-11T09:00:00Z";

async fn requirements(cluster: &common::Cluster, user_id: i64) -> Vec<MfaRequirement> {
    cluster
        .on(0, async || {
            MfaRequirement::query()
                .filter(MfaRequirement::user_id.eq(user_id))
                .get()
                .await
                .unwrap()
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_must_enroll_by_default() {
    let cluster = cluster(1, MfaServiceProvider::new()).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    cluster.travel_to("2027-12-11T09:00:00Z");

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_ok();
    assert!(requirements(&cluster, id(&taylor)).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everyone_must_enroll_after_the_grace() {
    let cluster = cluster(1, MfaServiceProvider::new().require(Requirement::Everyone)).await;
    cluster.travel_to(START);
    let taylor = cluster.on(0, async || user("Taylor").await).await;

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_ok();
    cluster.travel_to("2026-12-18T08:59:59Z");
    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_ok();

    cluster.travel_to("2026-12-18T09:00:00Z");
    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_redirect_to("/settings/two-factor");
    let refused = cluster
        .app()
        .get("/dashboard")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await;
    refused.assert_status(403);
    assert_eq!(
        refused.json()["error"],
        "enrollment_required",
        "{}",
        refused.json()
    );

    let rows = requirements(&cluster, id(&taylor)).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].organization_id, 0);
    assert_eq!(rows[0].required_at.to_string(), START);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_apply_to_their_users_alone() {
    let cluster = cluster_with(
        1,
        MfaServiceProvider::new().require(Requirement::roles(["admin"])),
        |app, _| app.with_env("MFA_GRACE_DAYS", "0"),
    )
    .await;
    let (taylor, mut admin) = cluster
        .on(0, async || (user("Taylor").await, user("Abigail").await))
        .await;
    admin.role = Some("admin".to_owned());

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_ok();
    cluster
        .app()
        .get("/dashboard")
        .acting_as(&admin)
        .await
        .assert_redirect_to("/settings/two-factor");
    assert!(requirements(&cluster, id(&taylor)).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_who_enrolled_is_challenged_rather_than_sent_to_set_up() {
    let cluster = cluster_with(
        1,
        MfaServiceProvider::new().require(Requirement::Everyone),
        |app, _| app.with_env("MFA_GRACE_DAYS", "0"),
    )
    .await;
    let taylor = cluster
        .on(0, async || {
            let taylor = user("Taylor").await;
            routes::enable(&taylor).await;
            taylor
        })
        .await;

    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_redirect_to("/two-factor-challenge");
}

#[cfg(feature = "organization")]
mod organizations {
    use laravel::http::{Middleware, Next, Request, Response};
    use laravel_organization::Organization;
    use serde_json::json;

    use super::*;

    /// Makes organization `X-Organization` current, as `IdentifyOrganization` would: `1` requires
    /// MFA in its settings, and `2` doesn't.
    #[derive(Clone, Copy)]
    struct Current;

    impl Middleware for Current {
        async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
            if let Some(id) = request
                .header("x-organization")
                .and_then(|id| id.parse::<i64>().ok())
            {
                let organization: Organization = serde_json::from_value(json!({
                    "id": id,
                    "owner_id": 1,
                    "name": format!("Organization {id}"),
                    "slug": format!("organization-{id}"),
                    "personal": false,
                    "settings": { "mfa": { "required": id == 1 } },
                    "deleted_at": null,
                    "suspended_at": null,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                }))
                .unwrap();
                organization.make_current();
            }
            Ok(next.run(request).await)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn organizations_that_require_it_apply_in_their_own_requests() {
        let cluster = cluster_with(
            1,
            MfaServiceProvider::new().require(Requirement::Organizations),
            |app, _| {
                app.with_env("MFA_GRACE_DAYS", "0")
                    .with_middleware(|middleware, _| {
                        middleware.web(|web| {
                            web.append(Current);
                        });
                    })
            },
        )
        .await;
        let taylor = cluster.on(0, async || user("Taylor").await).await;

        let get = |organization: Option<&str>| {
            let request = cluster.app().get("/dashboard").acting_as(&taylor);
            match organization {
                Some(id) => request.header("x-organization", id),
                None => request,
            }
        };
        get(None).await.assert_ok();
        get(Some("2")).await.assert_ok();
        get(Some("1"))
            .await
            .assert_redirect_to("/settings/two-factor");

        let rows = requirements(&cluster, id(&taylor)).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].organization_id, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_grace_starts_once_across_ten_servers() {
    let cluster = cluster(10, MfaServiceProvider::new().require(Requirement::Everyone)).await;
    let taylor = cluster.on(0, async || user("Taylor").await).await;
    // Each server's clock a minute on from the last, so the grace that won shows whose it is...
    let start: laravel::time::Timestamp = START.parse().unwrap();
    for (i, app) in cluster.apps.iter().enumerate() {
        app.travel_to(start + laravel::time::SignedDuration::from_mins(i64::try_from(i).unwrap()));
    }

    let apps = cluster.apps.clone();
    let statuses = cluster
        .race(10, |i| {
            let (app, taylor) = (apps[i].clone(), taylor.clone());
            Box::pin(async move { app.get("/dashboard").acting_as(&taylor).await.status() })
        })
        .await;
    assert!(statuses.iter().all(|status| *status == 200), "{statuses:?}");

    // ...and every server keeps it.
    let rows = requirements(&cluster, id(&taylor)).await;
    assert_eq!(rows.len(), 1, "one grace for the user");
    let ends = rows[0].required_at + laravel::time::SignedDuration::from_hours(7 * 24);
    for app in &cluster.apps {
        app.travel_to(ends - laravel::time::SignedDuration::from_secs(1));
    }
    cluster
        .app()
        .get("/dashboard")
        .acting_as(&taylor)
        .await
        .assert_ok();
    for app in &cluster.apps {
        app.travel_to(ends);
    }
    for app in &cluster.apps {
        app.get("/dashboard")
            .acting_as(&taylor)
            .await
            .assert_redirect_to("/settings/two-factor");
    }
}
