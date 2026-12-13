//! The package's one switch: whether the authorization server answers.

use laravel::feature::{RequireFeature, flag};

/// The switch for the authorization server, stored application-wide under `oauth`, on unless switched off.
///
/// Off, the authorization server is gone: every route of the package answers `404`, as a path that doesn't exist, the
/// page of connected agents included, and [`menu`](crate::menu) lists nothing. No client signs in, gets or refreshes a
/// token. Clients and grants stay, and are there again once it is back on. Tokens already issued are API tokens and
/// keep working until they expire, as the API tokens' switch decides; revoke them there to end them sooner.
///
/// ```no_run
/// use laravel::feature;
///
/// # async fn example() -> laravel::Result<()> {
/// feature::deactivate(laravel_rust_oauth::authorization_server).await?;
/// # Ok(())
/// # }
/// ```
#[flag(name = "oauth")]
pub fn authorization_server() -> bool {
    true
}

/// Lets the server's routes answer while [`authorization_server`] is on, and `404` otherwise.
pub(crate) fn while_switched_on() -> RequireFeature<authorization_server> {
    RequireFeature::new(authorization_server).otherwise(async || laravel::abort(404))
}
