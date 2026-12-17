//! Clients that describe themselves: a `client_id` that is an HTTPS URL names a metadata document the client
//! publishes there (OAuth Client ID Metadata Document, the way MCP prefers). The server fetches it the first time it
//! sees the client and again after an hour, and keeps what it needs.
//!
//! The URL comes from whoever starts a sign-in, so fetching it is guarded against server-side request forgery
//! (draft-ietf-oauth-client-id-metadata-document §6): the host must be a name, not an address, and resolve to public
//! addresses alone, which the connection then uses; no redirect is followed, no proxy asked, at most 5 KiB read,
//! within 5 seconds.

use std::error::Error as StdError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use laravel::db::Json;
use laravel::http::client::{self, reqwest};
use laravel::model::{create, update};
use laravel::prelude::*;
use serde::Deserialize;

use crate::assertion::SIGNING_ALGS;
use crate::client::{Client, ClientKind, LONGEST_NAME, is_name, is_redirect_uri};

/// How much of a document is read at most.
const LARGEST_DOCUMENT: usize = 5 * 1024;

/// How long a fetched document is trusted before it is fetched again.
const FRESH_FOR_MINUTES: i64 = 60;

/// Whether `client_id` is the URL of a metadata document: HTTPS, a host name, a path, and nothing that would let two
/// spellings name one client (§3): no fragment, query, user information, port of its own or dot segments.
pub(crate) fn is_document_url(client_id: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(client_id) else {
        return false;
    };

    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|host| !host.starts_with('[') && host.parse::<IpAddr>().is_err())
        && url.path() != "/"
        && url.as_str() == client_id
        && client_id.len() <= 255
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && !client_id.split('/').any(|segment| segment == "." || segment == "..")
}

/// The document client `client_id` names, fetched when it is new or its document is older than an hour; none when
/// the document can't be fetched or doesn't describe a client this server accepts, with the reason in the log.
pub(crate) async fn client(client_id: &str) -> laravel::Result<Option<Client>> {
    let known = Client::named(client_id).await?;
    if let Some(client) = &known
        && client.kind == ClientKind::Document
        && client
            .fetched_at
            .is_some_and(|fetched| fetched > laravel::now().minus(FRESH_FOR_MINUTES.minutes()).timestamp())
    {
        return Ok(known);
    }
    if known.as_ref().is_some_and(|client| client.kind != ClientKind::Document) {
        return Ok(None);
    }
    let Some(document) = fetch(client_id).await else {
        return Ok(None);
    };

    let now = laravel::now().timestamp();
    let client = match known {
        Some(mut client) => {
            update!(client {
                name: document.name,
                redirect_uris: Json(document.redirect_uris),
                fetched_at: Some(now),
                jwks_uri: document.jwks_uri,
                requires_assertion: document.requires_assertion,
            })
            .await?;
            client
        }
        // Two first requests for the same client fetch its document at once: the one that stores it second gets the
        // client the other stored.
        None => {
            Client::first_or_create(
                Client::client_id.eq(client_id),
                create!(Client {
                    name: document.name,
                    kind: ClientKind::Document,
                    secret_hash: None,
                    redirect_uris: Json(document.redirect_uris),
                    holder_type: None,
                    holder_id: None,
                    fetched_at: Some(now),
                    jwks_uri: document.jwks_uri,
                    requires_assertion: document.requires_assertion,
                    ..
                }),
            )
            .await?
        }
    };

    Ok((client.kind == ClientKind::Document).then_some(client))
}

/// What the server keeps of a document.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Described {
    pub(crate) name: String,
    pub(crate) redirect_uris: Vec<String>,
    pub(crate) jwks_uri: Option<String>,
    pub(crate) requires_assertion: bool,
}

#[derive(Deserialize)]
struct Document {
    client_id: String,
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_signing_alg: Option<String>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    client_secret: Option<serde_json::Value>,
}

/// How a client its document describes proves itself at the token endpoint.
#[derive(Debug, PartialEq, Eq)]
enum Authentication {
    /// By its `client_id` alone, with PKCE.
    Unsigned,
    /// With an assertion signed by a key at `jwks_uri`; by its `client_id` alone as well, when `required` is false.
    Signed { jwks_uri: String, required: bool },
}

impl Document {
    /// How the client proves itself, among the ways this server offers a client it knows by its document: `none`, and
    /// `private_key_jwt` with keys at a `jwks_uri` and an algorithm this server checks. The methods it offers count,
    /// and the one it prefers only when it lists none (draft-ietf-oauth-client-id-metadata-document §5). A client that
    /// offers both may use either; one that sends an assertion is held to it. A document may not offer a shared secret
    /// at all (§4.1).
    fn authentication(&self) -> Option<Authentication> {
        let preferred = self.token_endpoint_auth_method.as_deref();
        let offered: Vec<&str> = match &self.token_endpoint_auth_methods_supported {
            Some(offered) => offered.iter().map(String::as_str).collect(),
            None => vec![preferred.unwrap_or("none")],
        };
        let offers_a_secret = offered
            .iter()
            .copied()
            .chain(preferred)
            .any(|method| method.starts_with("client_secret"));
        if offers_a_secret || self.client_secret.is_some() {
            return None;
        }
        let unsigned = offered.contains(&"none");
        let signing_alg_checked = self
            .token_endpoint_auth_signing_alg
            .as_deref()
            .is_none_or(|alg| SIGNING_ALGS.contains(&alg));
        let keys = self
            .jwks_uri
            .as_deref()
            .filter(|uri| is_document_url(uri) && signing_alg_checked && offered.contains(&"private_key_jwt"));
        match (keys, unsigned) {
            (Some(jwks_uri), unsigned) => Some(Authentication::Signed {
                jwks_uri: jwks_uri.to_owned(),
                required: !unsigned,
            }),
            (None, true) => Some(Authentication::Unsigned),
            (None, false) => None,
        }
    }
}

/// The document at `client_id`, when it describes a client at exactly that URL that proves itself in a way this
/// server offers, with redirect URIs this server accepts (§4.1).
pub(crate) fn read(client_id: &str, body: &[u8]) -> Result<Described, &'static str> {
    let document: Document = serde_json::from_slice(body).map_err(|_unreadable| "not a metadata document")?;
    if document.client_id != client_id {
        return Err("its client_id isn't the URL it was fetched from");
    }
    let Some(authentication) = document.authentication() else {
        return Err("it asks for a client authentication this server doesn't offer documents");
    };
    if document.redirect_uris.is_empty() || !document.redirect_uris.iter().all(|uri| is_redirect_uri(uri)) {
        return Err("its redirect URIs are missing or not HTTPS or loopback addresses");
    }
    let (jwks_uri, requires_assertion) = match authentication {
        Authentication::Unsigned => (None, false),
        Authentication::Signed { jwks_uri, required } => (Some(jwks_uri), required),
    };

    Ok(Described {
        name: shown_name(document.client_name.as_deref(), client_id),
        redirect_uris: document.redirect_uris,
        jwks_uri,
        requires_assertion,
    })
}

/// The host of a document client's URL: what can be trusted about who runs it.
pub(crate) fn host(client_id: &str) -> Option<String> {
    reqwest::Url::parse(client_id)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
}

/// The name to show for a client: its own when it may be shown as it is, else the host of its URL, which is what
/// can be trusted about it anyway.
fn shown_name(name: Option<&str>, client_id: &str) -> String {
    match name.map(str::trim) {
        Some(name) if is_name(name) => name.to_owned(),
        _ => host(client_id).map_or_default(|host| host.chars().take(LONGEST_NAME).collect()),
    }
}

async fn fetch(client_id: &str) -> Option<Described> {
    if !is_document_url(client_id) {
        return None;
    }
    let refused = |reason: &str| {
        tracing::warn!(client_id, reason, "A client's metadata document is refused.");
        None
    };
    let body = match fetch_json(client_id, &["application/json"], LARGEST_DOCUMENT).await {
        Ok(fetched) => fetched.body,
        Err(NotFetched::Failed(error)) => {
            tracing::warn!(client_id, %error, "A client's metadata document can't be fetched.");
            return None;
        }
        Err(NotFetched::Refused(reason)) => return refused(reason),
        Err(NotFetched::TooLarge) => return refused("it is larger than 5 KiB or can't be read"),
    };

    read(client_id, &body).map_or_else(refused, Some)
}

/// A JSON document fetched from a public address: its body and its `Cache-Control`.
pub(crate) struct FetchedJson {
    pub(crate) body: Vec<u8>,
    pub(crate) cache_control: Option<String>,
}

/// Why no JSON document was fetched.
pub(crate) enum NotFetched {
    /// No answer came, such as when the host has no public address or doesn't answer within five seconds.
    Failed(client::Error),
    /// The answer isn't a document to read, for this reason.
    Refused(&'static str),
    /// The body is larger than the limit or can't be read.
    TooLarge,
}

/// The JSON document at `url`, asked for from its public addresses alone, within five seconds: answered with success,
/// as one of the content `types`, in no more than `limit` bytes.
pub(crate) async fn fetch_json(url: &str, types: &[&str], limit: usize) -> Result<FetchedJson, NotFetched> {
    let response = client::get(url)
        .accept_json()
        .timeout(5.seconds())
        .configure_transport(guarded)
        .stream()
        .await
        .map_err(NotFetched::Failed)?;
    if !response.successful() {
        return Err(NotFetched::Refused("it isn't there"));
    }
    let json = response
        .header("content-type")
        .and_then(|kind| kind.split(';').next())
        .is_some_and(|kind| types.contains(&kind.trim()));
    if !json {
        return Err(NotFetched::Refused("it isn't JSON"));
    }
    let cache_control = response.header("cache-control").map(str::to_owned);
    let body = read_at_most(response.chunks(), limit)
        .await
        .ok_or(NotFetched::TooLarge)?;

    Ok(FetchedJson { body, cache_control })
}

/// The whole body, when it is no larger than `limit`.
async fn read_at_most<S, B, E>(mut chunks: S, limit: usize) -> Option<Vec<u8>>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
{
    let mut body = Vec::new();
    while let Some(chunk) = std::future::poll_fn(|context| Pin::new(&mut chunks).poll_next(context)).await {
        body.extend_from_slice(chunk.ok()?.as_ref());
        if body.len() > limit {
            return None;
        }
    }

    Some(body)
}

/// The transport a document is fetched with: no redirect, no proxy, and only to public addresses, also when the
/// name resolves to another one than it did a moment ago.
fn guarded(transport: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    transport
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
}

/// Resolves a host to its public addresses alone, so a document can't be fetched from the server's own network.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addresses.is_empty() || !addresses.iter().all(|address| is_public(address.ip())) {
                let refused: Box<dyn StdError + Send + Sync> =
                    format!("{host} resolves to an address that isn't public").into();
                return Err(refused);
            }
            let addresses: reqwest::dns::Addrs = Box::new(addresses.into_iter());

            Ok(addresses)
        })
    }
}

/// Whether `address` is reachable on the public internet: none of the loopback, private, link-local, shared,
/// documentation, benchmarking, multicast or reserved ranges, also not as an IPv6 form of one. A network's own NAT64
/// (`64:ff9b:1::/48`, RFC 8215) and the retired 6to4 relays (`192.88.99.0/24`, RFC 7526) lead into a network, not to
/// the internet.
pub(crate) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_documentation()
        || address.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (18..20).contains(&b))
        || a >= 240)
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }
    let segments = address.segments();
    // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) carry an IPv4 address that decides.
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [_, _, _, _, _, _, high, low] = segments;
        return is_public_v4(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
    }
    if segments[0] == 0x2002 {
        return is_public_v4(Ipv4Addr::from((u32::from(segments[1]) << 16) | u32::from(segments[2])));
    }

    // Only global unicast (2000::/3) is fetched from: what IANA assigns later outside it stays out until it is listed
    // here. Inside it, the IETF's protocol assignments (2001::/23, among them Teredo and benchmarking) and the
    // documentation ranges (2001:db8::/32, 3fff::/20) are no agent's server.
    let [first, second, ..] = segments;
    (first & 0xe000) == 0x2000
        && !(first == 0x2001 && second < 0x0200)
        && !(first == 0x2001 && second == 0x0db8)
        && !(first == 0x3fff && second < 0x1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_name_resolving_to_the_servers_own_network_is_never_connected_to() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port to listen on");
        listener.set_nonblocking(true).expect("a listener that doesn't wait");
        let port = listener.local_addr().expect("its address").port();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let transport = guarded(reqwest::Client::builder()).build().expect("the transport");

        let fetched = transport
            .get(format!("http://localhost:{port}/client.json"))
            .timeout(std::time::Duration::from_secs(2))
            .send()
            .await;

        fetched.unwrap_err();
        assert!(
            listener
                .accept()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock),
            "a connection reached the server's own network"
        );
    }

    const URL: &str = "https://agent.example.com/oauth/client.json";

    #[test]
    fn a_document_url_is_https_with_a_host_name_and_a_path_in_one_spelling() {
        assert!(is_document_url(URL));
        for url in [
            "http://agent.example.com/client.json",
            "https://agent.example.com",
            "https://agent.example.com/",
            "https://203.0.113.9/client.json",
            "https://[2001:db8::1]/client.json",
            "https://agent.example.com:8443/client.json",
            "https://agent.example.com/client.json?v=1",
            "https://agent.example.com/client.json#me",
            "https://me@agent.example.com/client.json",
            "https://agent.example.com/a/../client.json",
            "https://Agent.example.com/client.json",
            "oauth_abc",
        ] {
            assert!(!is_document_url(url), "{url}");
        }
        assert!(!is_document_url(&format!(
            "https://agent.example.com/{}",
            "a".repeat(250)
        )));
    }

    #[test]
    fn a_document_describes_a_public_client_at_its_own_url() {
        let document = serde_json::json!({
            "client_id": URL,
            "client_name": "Agent",
            "redirect_uris": ["http://localhost/callback"],
            "token_endpoint_auth_method": "none",
        });

        assert_eq!(
            read(URL, document.to_string().as_bytes()),
            Ok(Described {
                name: "Agent".to_owned(),
                redirect_uris: vec!["http://localhost/callback".to_owned()],
                jwks_uri: None,
                requires_assertion: false,
            })
        );
    }

    #[test]
    fn a_document_for_another_url_a_secret_or_unsafe_redirects_is_refused() {
        let refused = |document: serde_json::Value| read(URL, document.to_string().as_bytes()).is_err();

        assert!(refused(
            serde_json::json!({ "client_id": "https://other.example.com/client.json", "redirect_uris": ["http://localhost/cb"] })
        ));
        assert!(refused(serde_json::json!({ "client_id": URL, "redirect_uris": [] })));
        assert!(refused(
            serde_json::json!({ "client_id": URL, "redirect_uris": ["http://evil.example.com/cb"] })
        ));
        assert!(refused(
            serde_json::json!({ "client_id": URL, "redirect_uris": ["http://localhost/cb"], "client_secret": "x" })
        ));
        assert!(refused(
            serde_json::json!({ "client_id": URL, "redirect_uris": ["http://localhost/cb"], "token_endpoint_auth_method": "client_secret_basic" })
        ));
        assert_eq!(read(URL, b"<html>"), Err("not a metadata document"));
    }

    #[test]
    fn a_document_that_offers_signed_assertions_names_where_its_keys_are() {
        let described = |offered: serde_json::Value, jwks_uri: &str, alg: &str| {
            let document = serde_json::json!({
                "client_id": URL,
                "redirect_uris": ["http://localhost/callback"],
                "token_endpoint_auth_methods_supported": offered,
                "token_endpoint_auth_signing_alg": alg,
                "jwks_uri": jwks_uri,
            });
            read(URL, document.to_string().as_bytes())
                .map(|described| (described.jwks_uri, described.requires_assertion))
        };
        let keys = "https://agent.example.com/jwks.json";

        assert_eq!(
            described(serde_json::json!(["private_key_jwt"]), keys, "ES256"),
            Ok((Some(keys.to_owned()), true))
        );
        assert_eq!(
            described(serde_json::json!(["none", "private_key_jwt"]), keys, "RS256"),
            Ok((Some(keys.to_owned()), false))
        );
        assert_eq!(described(serde_json::json!(["none"]), keys, "RS256"), Ok((None, false)));
        // Keys this server can't fetch safely or an algorithm it doesn't check leave `none` alone, or nothing.
        for (jwks_uri, alg) in [
            ("http://agent.example.com/jwks.json", "RS256"),
            ("https://10.0.0.1/jwks.json", "RS256"),
            ("https://agent.example.com/jwks.json?v=1", "RS256"),
            (keys, "HS256"),
            (keys, "none"),
        ] {
            assert_eq!(
                described(serde_json::json!(["none", "private_key_jwt"]), jwks_uri, alg),
                Ok((None, false))
            );
            described(serde_json::json!(["private_key_jwt"]), jwks_uri, alg).unwrap_err();
        }
    }

    #[test]
    fn a_name_that_may_not_be_shown_gives_way_to_the_host() {
        let named = |name: Option<&str>| shown_name(name, URL);

        assert_eq!(named(Some(" Agent ")), "Agent");
        assert_eq!(named(Some("Agent\u{202E}tnegA")), "agent.example.com");
        assert_eq!(named(Some("")), "agent.example.com");
        assert_eq!(named(None), "agent.example.com");
    }

    #[test]
    fn only_public_addresses_are_fetched_from() {
        for public in [
            "93.184.216.34",
            "1.1.1.1",
            "2606:4700::1111",
            "2a00:1450:4001::1",
            "2002:5db8:d822::1",
            "2001:200::1",
            "3fff:1000::1",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        for internal in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.0.8",
            "198.18.0.1",
            "203.0.113.9",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::5db8:d822",
            "64:ff9b:1:abcd::1",
            "192.88.99.1",
            "2002:7f00:1::1",
            "::127.0.0.1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:1ff::1",
            "3fff::1",
            "3fff:fff::1",
            "5f00::1",
            "4000::1",
            "1::1",
            "64:ff9b:0:0:1::1",
        ] {
            assert!(!is_public(internal.parse().unwrap()), "{internal}");
        }
    }
}
