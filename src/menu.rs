//! The package's page for the application's menu, as data: where it shows up is the application's decision.

use laravel::feature;
use laravel::prelude::*;
use serde::Serialize;

/// A page of the package an application may list in its menu.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct MenuItem {
    /// The key of its name in the package's wording, such as `oauth.connections.title`.
    pub label: &'static str,
    /// Where it is, as the application mounted [`routes`](crate::routes).
    pub href: String,
}

/// The pages of the package, in menu order: the signed-in person's connected agents.
///
/// None while the server is [switched off](crate::authorization_server): its pages answer `404` then.
///
/// # Errors
///
/// When the switch can't be read, or [`routes`](crate::routes) aren't mounted.
pub async fn menu() -> laravel::Result<Vec<MenuItem>> {
    if !feature::active(crate::authorization_server).await? {
        return Ok(Vec::new());
    }

    Ok(vec![MenuItem {
        label: "oauth.connections.title",
        href: route!(crate::connections::index)?,
    }])
}
