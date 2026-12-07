//! Secrets the server hands out: authorization codes, refresh tokens and client secrets. Each is random, shown once,
//! and stored only as its SHA-256: it is long and random, so a slow hash would only slow down every request.

use std::fmt;

use laravel::prelude::*;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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

/// The stored SHA-256 of a secret, in lowercase hex. Its debug output is `SecretHash([redacted])`.
#[derive(Clone, PartialEq, Eq, Newtype)]
pub struct SecretHash(String);

impl fmt::Debug for SecretHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHash([redacted])")
    }
}

impl SecretHash {
    /// The hash of `secret`, as it is stored and looked up.
    pub(crate) fn of(secret: &str) -> Self {
        Self(hex::encode(Sha256::digest(secret)))
    }

    /// Whether `secret` is the one hashed here. How long the answer takes doesn't tell how much of a guess was right.
    pub(crate) fn matches(&self, secret: &str) -> bool {
        self.0.as_bytes().ct_eq(Self::of(secret).0.as_bytes()).into()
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
        assert_eq!(
            SecretHash::of("abc").0,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(format!("{plain:?}"), "PlainSecret([redacted])");
        assert_eq!(format!("{hash:?}"), "SecretHash([redacted])");
    }
}
