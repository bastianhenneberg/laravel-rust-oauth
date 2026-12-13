//! Secrets the server hands out: authorization codes, refresh tokens and client secrets. Each is random, shown once,
//! and stored only as its SHA-256: it is long and random, so a slow hash would only slow down every request.

pub(crate) use laravel_rust_api_tokens::SecretHash;
pub use laravel_rust_support::PlainSecret;
use laravel_rust_support::random_token;

/// How many random letters and digits a secret has after its prefix: about 256 bits.
const RANDOM_LENGTH: usize = 43;

/// A new secret beginning with `prefix`, such as `oauth_rt_`, so secret scanners can tell it from random text, and
/// its hash.
///
/// # Errors
///
/// When the operating system can't provide random bytes.
pub(crate) fn generate(prefix: &str) -> laravel::Result<(PlainSecret, SecretHash)> {
    let plain = format!("{prefix}{}", random_token(RANDOM_LENGTH)?);
    let hash = SecretHash::of(&plain);

    Ok((PlainSecret::from(plain), hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_stored_as_sha256_and_shown_nowhere_by_accident() -> laravel::Result<()> {
        let (plain, hash) = generate("oauth_test_")?;

        assert!(plain.expose().starts_with("oauth_test_"));
        assert_eq!(plain.expose().len(), "oauth_test_".len() + RANDOM_LENGTH);
        assert!(hash.matches(plain.expose()));
        assert!(!hash.matches("oauth_test_guess"));
        assert_eq!(format!("{plain:?}"), "PlainSecret([removed])");
        assert_eq!(format!("{hash:?}"), "SecretHash([removed])");

        Ok(())
    }
}
