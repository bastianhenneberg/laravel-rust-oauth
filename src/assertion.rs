//! Clients that prove themselves with an assertion they sign, `private_key_jwt` (RFC 7523 §2.2, RFC 7521 §4.2): a
//! JSON Web Token the client signs with a key whose public half it publishes at the `jwks_uri` of its metadata
//! document.
//!
//! What is checked, as RFC 8725 and RFC 10070 (draft-ietf-oauth-rfc7523bis) ask: the algorithm is one of
//! [`SIGNING_ALGS`], never `none` or a shared secret; `iss` and `sub` are the client; `aud` is this server's issuer
//! identifier alone, so an assertion made for another server is useless here; it expires within five minutes; and its
//! `jti` is used once. The keys are fetched as the document is, from public addresses alone, at most 64 KiB, and kept
//! for as long as the client's server says, between five minutes and a day. When none of them verifies an assertion,
//! they are fetched again, as the client may have added a key since. Every fetch counts, the first and one that fails
//! as well: the key set at one `jwks_uri` is fetched at most once a minute, whatever it answers.

use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::cache;
use laravel::http::client;
use laravel::prelude::*;
use laravel::time::SignedDuration;
use laravel_rust_support::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::client::{Client, ClientKind};
use crate::document;
use crate::settings::Settings;

/// The `client_assertion_type` of a signed JSON Web Token (RFC 7523 §2.2).
pub(crate) const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The algorithms an assertion may be signed with (RFC 7518 §3): RSA with PKCS #1 v1.5 or PSS and SHA-256, ECDSA on
/// P-256, and Ed25519.
pub(crate) const SIGNING_ALGS: [&str; 4] = ["RS256", "PS256", "ES256", "EdDSA"];

/// How long an assertion may be.
const LONGEST_ASSERTION: usize = 8 * 1024;
/// How long a `jti` may be.
const LONGEST_JTI: usize = 255;
/// How much of a key set is read at most.
const LARGEST_KEY_SET: usize = 64 * 1024;
/// How far ahead an assertion may expire: one is made for a single request.
const LONGEST_LIFETIME_SECONDS: i64 = 5 * 60;
/// How far the client's clock may be off from the server's.
const LEEWAY_SECONDS: i64 = 60;
/// How long a key set is kept at least, at most, and when its server doesn't say.
const KEYS_KEPT_AT_LEAST: SignedDuration = SignedDuration::from_mins(5);
const KEYS_KEPT_AT_MOST: SignedDuration = SignedDuration::from_hours(24);
const KEYS_KEPT_BY_DEFAULT: SignedDuration = SignedDuration::from_hours(1);
/// How often a client's key set is fetched again for a key the server doesn't know yet.
const FETCH_AGAIN_AFTER: SignedDuration = SignedDuration::from_mins(1);

/// A client assertion as it came, its signature not yet checked.
pub(crate) struct Assertion<'a> {
    signed: &'a str,
    signature: Vec<u8>,
    header: Header,
    claims: Claims,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Claims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Audience>,
    exp: Option<i64>,
    nbf: Option<i64>,
    iat: Option<i64>,
    jti: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// A public key as a JSON Web Key (RFC 7517 §4), with the members the algorithms above need.
#[derive(Serialize, Deserialize)]
struct Jwk {
    kty: Option<String>,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

impl<'a> Assertion<'a> {
    /// The assertion in `jwt`, a JWS in its compact form whose header and claims are JSON objects; none when it isn't
    /// one.
    pub(crate) fn parse(jwt: &'a str) -> Option<Self> {
        if jwt.len() > LONGEST_ASSERTION {
            return None;
        }
        let (signed, signature) = jwt.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.')?;
        let decoded = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();

        Some(Self {
            signed,
            signature: decoded(signature)?,
            header: serde_json::from_slice(&decoded(header)?).ok()?,
            claims: serde_json::from_slice(&decoded(claims)?).ok()?,
        })
    }

    /// The client the assertion says it comes from, its `iss`.
    pub(crate) fn client_id(&self) -> Option<&str> {
        self.claims.iss.as_deref()
    }
}

/// Whether `assertion` proves that `client` sent it: a document client with keys, the claims it must make, a
/// signature by one of its keys, and a `jti` it didn't use before. Why not, when it doesn't.
///
/// # Errors
///
/// When the cache fails.
pub(crate) async fn verify(assertion: &Assertion<'_>, client: &Client) -> laravel::Result<Result<(), &'static str>> {
    let Some(jwks_uri) = client
        .jwks_uri
        .as_deref()
        .filter(|_| client.kind == ClientKind::Document)
    else {
        return Ok(Err("the client publishes no keys"));
    };
    if !SIGNING_ALGS.contains(&assertion.header.alg.as_str()) {
        return Ok(Err("its algorithm isn't one this server checks"));
    }
    if assertion.header.crit.is_some() {
        return Ok(Err("its header names extensions this server doesn't know"));
    }
    if !assertion.header.typ.as_deref().is_none_or(is_assertion_type) {
        return Ok(Err("its typ names another kind of token"));
    }
    let issuer = laravel::resolve::<Settings>().await?.issuer();
    let now = laravel::now().timestamp().as_second();
    let expires = match checked_claims(&assertion.claims, &client.client_id, &issuer, now) {
        Ok(expires) => expires,
        Err(reason) => return Ok(Err(reason)),
    };
    if !is_signed(assertion, jwks_uri).await? {
        return Ok(Err("no key of the client's verifies its signature"));
    }
    let jti = assertion.claims.jti.as_deref().unwrap_or_default();
    let used = format!("oauth:assertion:{}", sha256_hex(format!("{}\n{jti}", client.client_id)));
    let kept = SignedDuration::from_secs(expires + LEEWAY_SECONDS - now).max(SignedDuration::from_secs(1));
    if !cache::add(&used, true, kept).await? {
        return Ok(Err("its jti was used before"));
    }

    Ok(Ok(()))
}

/// Whether a header's `typ` may name a client assertion: a JSON Web Token as such, or one for client authentication
/// (RFC 10070). Any other kind, such as an access token's `at+jwt`, was made for something else (RFC 8725 §3.11).
fn is_assertion_type(typ: &str) -> bool {
    let typ = typ.to_ascii_lowercase();
    let typ = typ.strip_prefix("application/").unwrap_or(&typ);
    matches!(typ, "jwt" | "client-authentication+jwt")
}

/// The claims an assertion of `client_id` for the server `issuer` must make at `now`; when it expires, if it does.
fn checked_claims(claims: &Claims, client_id: &str, issuer: &str, now: i64) -> Result<i64, &'static str> {
    if claims.iss.as_deref() != Some(client_id) || claims.sub.as_deref() != Some(client_id) {
        return Err("its iss and sub aren't the client");
    }
    let for_this_server = match &claims.aud {
        Some(Audience::One(audience)) => audience == issuer,
        Some(Audience::Many(audiences)) => audiences.len() == 1 && audiences[0] == issuer,
        None => false,
    };
    if !for_this_server {
        return Err("its aud isn't this server's issuer identifier alone");
    }
    let Some(expires) = claims.exp else {
        return Err("it doesn't expire");
    };
    if expires.saturating_add(LEEWAY_SECONDS) < now {
        return Err("it expired");
    }
    if expires > now + LONGEST_LIFETIME_SECONDS + LEEWAY_SECONDS {
        return Err("it expires later than five minutes from now");
    }
    let later = |claim: Option<i64>| claim.is_some_and(|at| at > now + LEEWAY_SECONDS);
    if later(claims.nbf) || later(claims.iat) {
        return Err("it isn't valid yet");
    }
    if claims
        .jti
        .as_deref()
        .is_none_or(|jti| jti.is_empty() || jti.len() > LONGEST_JTI)
    {
        return Err("its jti is missing or too long");
    }

    Ok(expires)
}

/// Whether a key at `jwks_uri` verifies the assertion's signature. When none of those kept does, or none are kept, the
/// set is fetched, at most once a minute: the client may have added a key since.
async fn is_signed(assertion: &Assertion<'_>, jwks_uri: &str) -> laravel::Result<bool> {
    let kept_under = format!("oauth:jwks:{}", sha256_hex(jwks_uri));
    if cache::get::<Vec<Jwk>>(&kept_under)
        .await?
        .is_some_and(|keys| signs(assertion, &keys))
    {
        return Ok(true);
    }
    let fetched = format!("oauth:jwks-fetched:{}", sha256_hex(jwks_uri));
    if !cache::add(&fetched, true, FETCH_AGAIN_AFTER).await? {
        return Ok(false);
    }
    let Some((keys, kept)) = fetch(jwks_uri).await else {
        return Ok(false);
    };
    let signed = signs(assertion, &keys);
    cache::put(&kept_under, &keys, kept).await?;

    Ok(signed)
}

/// Whether the key the assertion names verifies it: of the keys that may sign with its algorithm and are of the type
/// it needs, the one with its key ID, or without a key ID the only one. A set with several such keys needs the key ID,
/// so that an assertion costs one check of a signature, not one for each key.
fn signs(assertion: &Assertion<'_>, keys: &[Jwk]) -> bool {
    let alg = assertion.header.alg.as_str();
    let mut fitting = keys
        .iter()
        .filter(|key| key.usage.as_deref().is_none_or(|usage| usage == "sig"))
        .filter(|key| key.alg.as_deref().is_none_or(|own| own == alg))
        .filter(|key| is_of_type_for(key, alg));
    let named = match &assertion.header.kid {
        Some(kid) => fitting.find(|key| key.kid.as_ref() == Some(kid)),
        None => the_only(fitting),
    };

    named.is_some_and(|key| verifies(key, alg, assertion.signed.as_bytes(), &assertion.signature))
}

/// The one item of `items`, none when there are none or several.
fn the_only<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

/// Whether `key` is of the type and curve `alg` signs with (RFC 7518 §6, RFC 8037 §2).
fn is_of_type_for(key: &Jwk, alg: &str) -> bool {
    matches!(
        (alg, key.kty.as_deref(), key.crv.as_deref()),
        ("RS256" | "PS256", Some("RSA"), _)
            | ("ES256", Some("EC"), Some("P-256"))
            | ("EdDSA", Some("OKP"), Some("Ed25519"))
    )
}

/// Whether `key`, of the type `alg` needs, verifies `signature` over `signed` with `alg`.
fn verifies(key: &Jwk, alg: &str, signed: &[u8], signature: &[u8]) -> bool {
    let decoded = |member: &Option<String>| member.as_deref().and_then(|text| URL_SAFE_NO_PAD.decode(text).ok());
    match alg {
        "RS256" | "PS256" => {
            let (Some(n), Some(e)) = (decoded(&key.n), decoded(&key.e)) else {
                return false;
            };
            let parameters = if alg == "RS256" {
                &signature::RSA_PKCS1_2048_8192_SHA256
            } else {
                &signature::RSA_PSS_2048_8192_SHA256
            };
            RsaPublicKeyComponents { n, e }
                .verify(parameters, signed, signature)
                .is_ok()
        }
        "ES256" => {
            let (Some(x), Some(y)) = (decoded(&key.x), decoded(&key.y)) else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let point = [&[0x04][..], &x, &y].concat();
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(signed, signature)
                .is_ok()
        }
        "EdDSA" => decoded(&key.x).is_some_and(|x| {
            UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(signed, signature)
                .is_ok()
        }),
        _ => false,
    }
}

/// The key set at `jwks_uri`, fetched as a metadata document is, and how long to keep it.
async fn fetch(jwks_uri: &str) -> Option<(Vec<Jwk>, SignedDuration)> {
    let refused = |reason: &str| {
        tracing::warn!(jwks_uri, reason, "A client's key set is refused.");
        None
    };
    let sent = client::get(jwks_uri)
        .accept_json()
        .timeout(5.seconds())
        .configure_transport(document::guarded)
        .stream()
        .await;
    let response = match sent {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(jwks_uri, %error, "A client's key set can't be fetched.");
            return None;
        }
    };
    if !response.successful() {
        return refused("it isn't there");
    }
    let json = response.header("content-type").is_some_and(|kind| {
        kind.split(';')
            .next()
            .is_some_and(|kind| matches!(kind.trim(), "application/json" | "application/jwk-set+json"))
    });
    if !json {
        return refused("it isn't JSON");
    }
    let kept = kept_for(response.header("cache-control"));
    let Some(body) = document::read_at_most(response.chunks(), LARGEST_KEY_SET).await else {
        return refused("it is larger than 64 KiB or can't be read");
    };
    let Ok(published) = serde_json::from_slice::<JwkSet>(&body) else {
        return refused("it isn't a JSON Web Key Set");
    };

    Some((published.keys, kept))
}

/// How long to keep a key set by its `Cache-Control`: its `max-age`, between five minutes and a day, or an hour.
fn kept_for(cache_control: Option<&str>) -> SignedDuration {
    cache_control
        .into_iter()
        .flat_map(|value| value.split(','))
        .find_map(|directive| {
            let (name, seconds) = directive.trim().split_once('=')?;
            name.eq_ignore_ascii_case("max-age").then_some(seconds)
        })
        .and_then(|seconds| seconds.trim_matches('"').parse::<i64>().ok())
        .map_or(KEYS_KEPT_BY_DEFAULT, |seconds| {
            SignedDuration::from_secs(seconds).clamp(KEYS_KEPT_AT_LEAST, KEYS_KEPT_AT_MOST)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "https://agent.example.com/client.json";
    const ISSUER: &str = "https://app.example.com";
    const NOW: i64 = 1_800_000_000;

    fn claims(changed: impl FnOnce(&mut serde_json::Value)) -> Claims {
        let mut claims = serde_json::json!({
            "iss": CLIENT,
            "sub": CLIENT,
            "aud": ISSUER,
            "exp": NOW + 60,
            "iat": NOW,
            "jti": "a3f1c9",
        });
        changed(&mut claims);
        serde_json::from_value(claims).unwrap()
    }

    fn checked(changed: impl FnOnce(&mut serde_json::Value)) -> Result<i64, &'static str> {
        checked_claims(&claims(changed), CLIENT, ISSUER, NOW)
    }

    #[test]
    fn an_assertion_of_the_client_for_this_server_that_expires_soon_holds() {
        assert_eq!(checked(|_| {}), Ok(NOW + 60));
        assert_eq!(
            checked(|claims| claims["aud"] = serde_json::json!([ISSUER])),
            Ok(NOW + 60)
        );
        assert_eq!(
            checked(|claims| claims["exp"] = serde_json::json!(NOW + 360)),
            Ok(NOW + 360)
        );
        assert_eq!(
            checked(|claims| claims["exp"] = serde_json::json!(NOW - 60)),
            Ok(NOW - 60)
        );
    }

    #[test]
    fn an_assertion_for_another_server_or_client_is_refused() {
        for changed in [
            |claims: &mut serde_json::Value| claims["aud"] = serde_json::json!(format!("{ISSUER}/oauth/token")),
            |claims: &mut serde_json::Value| claims["aud"] = serde_json::json!([ISSUER, "https://other.example.com"]),
            |claims: &mut serde_json::Value| claims["aud"] = serde_json::json!([]),
            |claims: &mut serde_json::Value| claims["aud"] = serde_json::Value::Null,
            |claims: &mut serde_json::Value| claims["iss"] = serde_json::json!("https://other.example.com/client.json"),
            |claims: &mut serde_json::Value| claims["sub"] = serde_json::json!("someone"),
        ] {
            checked(changed).unwrap_err();
        }
    }

    #[test]
    fn an_assertion_that_expired_lasts_too_long_or_has_no_jti_is_refused() {
        for changed in [
            |claims: &mut serde_json::Value| claims["exp"] = serde_json::json!(NOW - 61),
            |claims: &mut serde_json::Value| claims["exp"] = serde_json::json!(NOW + 361),
            |claims: &mut serde_json::Value| claims["exp"] = serde_json::Value::Null,
            |claims: &mut serde_json::Value| claims["nbf"] = serde_json::json!(NOW + 61),
            |claims: &mut serde_json::Value| claims["iat"] = serde_json::json!(NOW + 61),
            |claims: &mut serde_json::Value| claims["jti"] = serde_json::Value::Null,
            |claims: &mut serde_json::Value| claims["jti"] = serde_json::json!(""),
            |claims: &mut serde_json::Value| claims["jti"] = serde_json::json!("j".repeat(256)),
        ] {
            checked(changed).unwrap_err();
        }
    }

    #[test]
    fn only_a_compact_jws_with_json_parts_is_read() {
        let part = |json: &str| URL_SAFE_NO_PAD.encode(json);
        let jwt = format!(
            "{}.{}.{}",
            part(r#"{"alg":"ES256"}"#),
            part(r#"{"iss":"x"}"#),
            part("sig")
        );

        let assertion = Assertion::parse(&jwt).unwrap();
        assert_eq!(assertion.client_id(), Some("x"));
        assert_eq!(assertion.signature, b"sig");
        assert!(Assertion::parse(&format!("{jwt}.more")).is_none());
        assert!(Assertion::parse("eyJhbGciOiJSUzI1NiJ9.e30").is_none());
        assert!(Assertion::parse(&format!("{}.{}.{}", part("[]"), part("{}"), part("s"))).is_none());
        assert!(Assertion::parse(&format!("{}=.{}.{}", part(r#"{"alg":"ES256"}"#), part("{}"), part("s"))).is_none());
        assert!(Assertion::parse(&"a".repeat(LONGEST_ASSERTION + 1)).is_none());
    }

    #[test]
    fn only_a_token_for_client_authentication_is_an_assertion() {
        for typ in [
            "JWT",
            "jwt",
            "application/jwt",
            "client-authentication+jwt",
            "application/client-authentication+jwt",
        ] {
            assert!(is_assertion_type(typ), "{typ}");
        }
        for typ in ["at+jwt", "application/at+jwt", "secevent+jwt", "logout+jwt", "JOSE", ""] {
            assert!(!is_assertion_type(typ), "{typ}");
        }
    }

    #[test]
    fn a_key_set_is_kept_as_its_server_says_within_bounds() {
        assert_eq!(kept_for(None), KEYS_KEPT_BY_DEFAULT);
        assert_eq!(kept_for(Some("public, max-age=600")), SignedDuration::from_mins(10));
        assert_eq!(kept_for(Some("max-age=5")), KEYS_KEPT_AT_LEAST);
        assert_eq!(kept_for(Some("max-age=999999")), KEYS_KEPT_AT_MOST);
        assert_eq!(kept_for(Some("no-cache")), KEYS_KEPT_BY_DEFAULT);
        assert_eq!(kept_for(Some("Public, MAX-AGE=600")), SignedDuration::from_mins(10));
    }
}
