//! Every message the package answers with, each written once: the macro makes its constant and its entry in
//! [`MESSAGES`], so the list can't miss one.

/// Declares each message as a `pub const` and lists it in [`MESSAGES`] under its name.
macro_rules! messages {
    ($($(#[$doc:meta])* $constant:ident as $name:literal = $text:literal;)*) => {
        $($(#[$doc])* pub const $constant: &str = $text;)*

        /// Every message the package answers with, by a name with the package's prefix.
        ///
        /// A name is `oauth_` and its constant's name in lowercase, such as `oauth_too_many_grants`, so it
        /// can't collide with another package's in the application's translations.
        ///
        /// They are the errors of registering a client and of the consent, as English sentences. An application
        /// translates them by their text, such as by handing this list to its translations, so a new message in an
        /// update is never missed.
        pub const MESSAGES: &[(&str, &str)] = &[$(($name, $constant)),*];

        #[cfg(test)]
        const CONSTANTS: &[(&str, &str)] = &[$((stringify!($constant), $name)),*];
    };
}

messages! {
    /// The error under `name` for a client's name that is empty, longer than 100 characters or holds control or
    /// invisible characters. Translate it by this text.
    CLIENT_NAME_INVALID as "oauth_client_name_invalid" = "Choose a name of at most 100 visible characters.";
    /// The error under `redirect_uris` for a public client without any. Translate it by this text.
    REDIRECT_URIS_REQUIRED as "oauth_redirect_uris_required" = "A public client needs at least one redirect URI.";
    /// The error under `redirect_uris` for one that isn't an HTTPS address or an HTTP address on a loopback host, or
    /// has a fragment or a parameter the answer brings, such as `code`. Translate it by this text.
    REDIRECT_URI_INVALID as "oauth_redirect_uri_invalid" =
        "Redirect URIs must be HTTPS addresses, or HTTP addresses on 127.0.0.1, [::1] or localhost, without a fragment or parameters such as code or state.";
    /// The error under `scopes` when a person allows a client nothing. Translate it by this text.
    SCOPES_REQUIRED as "oauth_scopes_required" = "Choose at least one permission.";
    /// The error under `scopes` when a person has as many connected agents as allowed. Translate it by this text.
    TOO_MANY_GRANTS as "oauth_too_many_grants" = "You have connected as many agents as allowed. Disconnect one first.";
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{CONSTANTS, MESSAGES};

    #[test]
    fn every_name_is_the_constants_with_the_package_prefix_and_used_once() {
        for (constant, name) in CONSTANTS {
            assert_eq!(*name, format!("oauth_{}", constant.to_lowercase()));
        }
        let names: BTreeSet<&str> = MESSAGES.iter().map(|(name, _)| *name).collect();
        let texts: BTreeSet<&str> = MESSAGES.iter().map(|(_, text)| *text).collect();

        assert_eq!(names.len(), MESSAGES.len());
        assert_eq!(texts.len(), MESSAGES.len());
    }
}
