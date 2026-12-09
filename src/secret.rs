//! Secrets the server hands out: authorization codes, refresh tokens and client secrets. Each is random, shown once,
//! and stored only as its SHA-256: it is long and random, so a slow hash would only slow down every request.

use std::fmt;

pub(crate) use laravel_rust_api_tokens::SecretHash;

/// How many random letters and digits a secret has after its prefix: about 256 bits.
const RANDOM_LENGTH: usize = 43;

/// A secret as its client gets it, once. Its debug output is `PlainSecret([redacted])`, and it has no `Display` and
/// no `Serialize`, so it reaches no log line, page or JSON by accident.
pub struct PlainSecret(String);

impl PlainSecret {
    /// The secret as text, to hand it to its client.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PlainSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlainSecret([redacted])")
    }
}

/// A new secret beginning with `prefix`, such as `oauth_rt_`, so secret scanners can tell it from random text, and
/// its hash.
pub(crate) fn generate(prefix: &str) -> (PlainSecret, SecretHash) {
    let plain = format!("{prefix}{}", laravel::str::random(RANDOM_LENGTH));
    let hash = SecretHash::of(&plain);

    (PlainSecret(plain), hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_stored_as_sha256_and_shown_nowhere_by_accident() {
        let (plain, hash) = generate("oauth_test_");

        assert!(plain.expose().starts_with("oauth_test_"));
        assert_eq!(plain.expose().len(), "oauth_test_".len() + RANDOM_LENGTH);
        assert!(hash.matches(plain.expose()));
        assert!(!hash.matches("oauth_test_guess"));
        assert_eq!(format!("{plain:?}"), "PlainSecret([redacted])");
        assert_eq!(format!("{hash:?}"), "SecretHash([redacted])");
    }
}
