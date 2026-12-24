//! Every message the package answers with: the errors of registering a client and of the consent, as English
//! sentences.
//!
//! The English text is the key of its translation in `lang`, which the framework looks up with `lang::get!`.

/// The error under `name` for a client's name that is empty, longer than 100 characters or holds control or
/// invisible characters.
pub const CLIENT_NAME_INVALID: &str = "Choose a name of at most 100 visible characters.";
/// The error under `redirect_uris` for a public client without any.
pub const REDIRECT_URIS_REQUIRED: &str = "A public client needs at least one redirect URI.";
/// The error under `redirect_uris` for one that isn't an HTTPS address or an HTTP address on a loopback host, or
/// has a fragment or a parameter the answer brings, such as `code`.
pub const REDIRECT_URI_INVALID: &str = "Redirect URIs must be HTTPS addresses, or HTTP addresses on 127.0.0.1, [::1] or localhost, without a fragment or parameters such as code or state.";
/// The error under `scopes` when a person allows a client nothing.
pub const SCOPES_REQUIRED: &str = "Choose at least one permission.";
/// The error under `scopes` when a person has as many connected agents as allowed.
pub const TOO_MANY_GRANTS: &str = "You have connected as many agents as allowed. Disconnect one first.";
