//! The package's page for the application's menu, as data: where it shows up is the application's decision.

use laravel::feature::{self, Feature as _};
use laravel::prelude::*;
pub use laravel_rust_support::MenuItem;

use crate::switch::authorization_server;

/// The pages of the package, in menu order: the signed-in person's connected agents.
///
/// None while the server is [switched off](crate::authorization_server): its pages answer `404` then.
///
/// # Errors
///
/// When the switch can't be read, or [`routes`](crate::routes) aren't mounted.
pub async fn menu() -> laravel::Result<Vec<MenuItem>> {
    if !feature::active(authorization_server).await? {
        return Ok(Vec::new());
    }

    Ok(vec![MenuItem::new(
        "oauth.connections.title",
        route!(crate::connections::index)?,
        authorization_server::NAME,
    )])
}
