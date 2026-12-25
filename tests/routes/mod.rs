//! Pages behind the middleware, on a cluster: `/dashboard` behind `RequireMfa`, and `/account`
//! behind `RequireMfa::step_up()`.

#![allow(dead_code, reason = "each test file uses some of these")]

use laravel::db::{self, values};
use laravel::foundation::ApplicationBuilder;
use laravel::time::Timestamp;
use laravel_mfa::prelude::*;
use serde_json::{Value, json};

use crate::common::{self, Cluster, User};

async fn page() -> &'static str {
    "ok"
}

/// `n` instances with `provider` and the pages.
pub async fn cluster(n: usize, provider: MfaServiceProvider<User>) -> Cluster {
    cluster_with(n, provider, |app, _| app).await
}

/// `n` instances with `provider` and the pages, each changed by `configure` from its number, as
/// for its env.
pub async fn cluster_with(
    n: usize,
    provider: MfaServiceProvider<User>,
    configure: impl Fn(ApplicationBuilder, usize) -> ApplicationBuilder,
) -> Cluster {
    common::cluster_with(n, |url, i| {
        let provider = provider.clone();
        configure(common::application(url), i)
            .with_providers(move |providers| {
                providers.add(provider);
            })
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route.get("/dashboard", page).middleware(RequireMfa);
                    route
                        .get("/account", page)
                        .middleware(RequireMfa::step_up());
                });
            })
    })
    .await
}

/// The key the package's tables keep for `user`.
pub fn id(user: &User) -> i64 {
    i64::try_from(user.id).unwrap()
}

/// Give `user` a confirmed TOTP factor, so the middleware challenges them.
pub async fn enable(user: &User) {
    let now = laravel::now().timestamp();
    db::table("mfa_factors")
        .insert(values! {
            user_id: id(user),
            factor: "totp",
            confirmed_at: now,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
}

/// A session in which `user` passed the challenge at `at`.
pub fn passed(user: &User, at: Timestamp) -> Value {
    json!({ "mfa.passed": { "user_type": "user", "user_id": id(user), "at": at.as_second() } })
}
