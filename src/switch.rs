//! The package's one switch: whether the authorization server answers.

use laravel::feature::{RequireFeature, flag};

/// The switch for the authorization server, stored application-wide under `oauth`, on unless switched off.
///
/// Off, every route of the server answers `404`, as a path that doesn't exist: no client signs in, gets or refreshes
/// a token. Tokens already issued keep working until they expire, as API tokens do; to end them, revoke the grants on
/// the page of connected agents. The page of connected agents isn't behind the switch, so grants can be revoked while
/// it is off.
///
/// ```ignore
/// use laravel::feature;
///
/// feature::deactivate(laravel_rust_oauth::authorization_server).await?;
/// ```
#[flag(name = "oauth")]
pub fn authorization_server() -> bool {
    true
}

/// Lets the server's routes answer while [`authorization_server`] is on, and `404` otherwise.
pub(crate) fn while_switched_on() -> RequireFeature<authorization_server> {
    RequireFeature::new(authorization_server).otherwise(async || laravel::abort(404))
}
