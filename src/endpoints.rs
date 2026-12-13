//! The endpoints clients call without a browser.
//!
//! The server's metadata (RFC 8414), the token endpoint (RFC 6749 §3.2) and revocation (RFC 7009). They keep no session and check no CSRF token: mount them among the API routes.
#![expect(
    clippy::missing_errors_doc,
    reason = "route handlers: their errors become HTTP responses, not something a caller handles"
)]

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::config::app::App;
use laravel::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel_rust_api_tokens::ApiToken;
use laravel_rust_support::ClientKey;
use serde::Serialize;

use crate::assertion::{ASSERTION_TYPE, Assertion, SIGNING_ALGS};
use crate::client::{Client, ClientKind};
use crate::error::OAuthError;
use crate::events::RevokedBecause;
use crate::grant::{self, Exchange, Grant, Refresh, RefreshToken};
use crate::holders::Holders;
use crate::scope;
use crate::secret::SecretHash;
use crate::settings::Settings;

/// The server's issuer identifier: `APP_URL`, without a trailing slash (RFC 8414 §2), whatever host a request names. A
/// client compares it with the `iss` of the authorization response (RFC 9207) and names it as the `aud` of its assertion
/// (RFC 7523): one that followed the request's host would let a request choose which server it speaks to.
pub(crate) fn issuer() -> String {
    let config = laravel::config();

    config.section::<App>().url.trim_end_matches('/').to_owned()
}

/// `url`, one of the server's own, under the [issuer] instead of the host the request named.
fn at_issuer(url: String) -> String {
    let requested = laravel::url::to("/");
    match url.strip_prefix(requested.trim_end_matches('/')) {
        Some(path) => format!("{}{path}", issuer()),
        None => url,
    }
}

#[derive(Serialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: String,
    response_types_supported: [&'static str; 1],
    response_modes_supported: [&'static str; 1],
    grant_types_supported: Vec<&'static str>,
    code_challenge_methods_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: [&'static str; 4],
    token_endpoint_auth_signing_alg_values_supported: [&'static str; 4],
    revocation_endpoint_auth_methods_supported: [&'static str; 4],
    revocation_endpoint_auth_signing_alg_values_supported: [&'static str; 4],
    scopes_supported: Vec<&'static str>,
    client_id_metadata_document_supported: bool,
    authorization_response_iss_parameter_supported: bool,
}

/// `GET /.well-known/oauth-authorization-server`: what a client needs to know to sign in here (RFC 8414 §3).
pub async fn metadata() -> laravel::Result<Response> {
    let settings = laravel::resolve::<Settings>().await?;
    let holders = laravel::resolve::<Holders>().await?;
    let mut grant_types = vec!["authorization_code", "refresh_token"];
    if holders.services.is_some() {
        grant_types.push("client_credentials");
    }
    let methods = ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"];
    let metadata = Metadata {
        issuer: issuer(),
        authorization_endpoint: at_issuer(route!(crate::authorize::show)?),
        token_endpoint: at_issuer(route!(token)?),
        revocation_endpoint: at_issuer(route!(revoke)?),
        response_types_supported: ["code"],
        response_modes_supported: ["query"],
        grant_types_supported: grant_types,
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: methods,
        token_endpoint_auth_signing_alg_values_supported: SIGNING_ALGS,
        revocation_endpoint_auth_methods_supported: methods,
        revocation_endpoint_auth_signing_alg_values_supported: SIGNING_ALGS,
        scopes_supported: settings
            .scopes
            .iter()
            .map(laravel_rust_api_tokens::Ability::name)
            .collect(),
        client_id_metadata_document_supported: true,
        authorization_response_iss_parameter_supported: true,
    };

    Ok(Json(metadata)
        .into_response()
        .with_header(CACHE_CONTROL, "public, max-age=3600"))
}

/// `POST /oauth/token`: tokens for a code, a refresh token or, for a confidential client, its own credentials.
pub async fn token(request: Request) -> laravel::Result<Response> {
    count_attempt(&request).await?;

    let answer = match exchange(&request).await? {
        Ok(tokens) => Json(tokens)
            .into_response()
            .with_header(CACHE_CONTROL, "no-store")
            .with_header(PRAGMA, "no-cache"),
        Err(error) => error.into_response(),
    };

    Ok(answer)
}

async fn exchange(request: &Request) -> laravel::Result<Result<grant::Tokens, OAuthError>> {
    let settings = laravel::resolve::<Settings>().await?;
    let form = match Form::read(request) {
        Ok(form) => form,
        Err(error) => return Ok(Err(error)),
    };
    let client = match authenticated_client(request, &form).await? {
        Ok(client) => client,
        Err(error) => return Ok(Err(error)),
    };
    let resource = form.get("resource");
    if resource.is_some_and(|resource| !grant::is_resource(resource, &(settings.resource)())) {
        return Ok(Err(OAuthError::InvalidTarget));
    }

    match form.get("grant_type") {
        Some("authorization_code") if client.kind != ClientKind::Confidential => {
            let Some(code) = form.get("code") else {
                return Ok(Err(OAuthError::InvalidRequest("The code is missing.")));
            };
            let asked = Exchange {
                code,
                redirect_uri: form.get("redirect_uri"),
                verifier: form.get("code_verifier"),
                resource,
            };
            grant::exchange(&client, asked).await
        }
        Some("refresh_token") if client.kind != ClientKind::Confidential => {
            let Some(refresh_token) = form.get("refresh_token") else {
                return Ok(Err(OAuthError::InvalidRequest("The refresh token is missing.")));
            };
            let scopes = match form.get("scope") {
                Some(text) => match scope::parse(Some(text), &settings) {
                    Some(scopes) => Some(scopes),
                    None => return Ok(Err(OAuthError::InvalidScope)),
                },
                None => None,
            };
            let asked = Refresh {
                token: refresh_token,
                scopes,
                resource,
            };
            grant::refresh(&client, asked).await
        }
        Some("client_credentials") if client.kind == ClientKind::Confidential => {
            // Without a scope, everything its holder may give (RFC 6749 §3.3 leaves the default to the server).
            let scopes = match form.get("scope") {
                Some(text) => match scope::parse(Some(text), &settings) {
                    Some(scopes) => scopes,
                    None => return Ok(Err(OAuthError::InvalidScope)),
                },
                None => settings.scopes.clone(),
            };
            grant::client_credentials(&client, scopes, &(settings.resource)()).await
        }
        Some("authorization_code" | "refresh_token" | "client_credentials") => Ok(Err(OAuthError::UnauthorizedClient)),
        Some(_) => Ok(Err(OAuthError::UnsupportedGrantType)),
        None => Ok(Err(OAuthError::InvalidRequest("The grant_type is missing."))),
    }
}

/// `POST /oauth/revoke`: the client ends a grant with its refresh token or its access token (RFC 7009).
///
/// The answer is `200` whether there was anything to end or not, so it tells nothing about tokens that aren't the client's.
pub async fn revoke(request: Request) -> laravel::Result<Response> {
    count_attempt(&request).await?;

    let form = match Form::read(&request) {
        Ok(form) => form,
        Err(error) => return Ok(error.into_response()),
    };
    let client = match authenticated_client(&request, &form).await? {
        Ok(client) => client,
        Err(error) => return Ok(error.into_response()),
    };
    let Some(token) = form.get("token") else {
        return Ok(OAuthError::InvalidRequest("The token is missing.").into_response());
    };
    if let Some(grant) = grant_of(token).await?
        && grant.oauth_client_id == client.id
    {
        grant.revoke(RevokedBecause::ClientAsked).await?;
    }

    Ok(StatusCode::OK.into_response().with_header(CACHE_CONTROL, "no-store"))
}

/// Counts a request of the address `request` comes from, or answers `429` once it made too many this minute. Each
/// counts before anything is looked up, so guesses that arrive at once can't all be looked up before the first one is
/// counted.
async fn count_attempt(request: &Request) -> laravel::Result<()> {
    let settings = laravel::resolve::<Settings>().await?;
    let key = format!("oauth:{}", ClientKey::from(request.ip()));
    rate_limit::attempt(&key, Limit::per_minute(settings.client_requests_per_minute)).await??;

    Ok(())
}

/// The grant `token` belongs to, a refresh token or an access token alike.
async fn grant_of(token: &str) -> laravel::Result<Option<Grant>> {
    let refreshed = RefreshToken::query()
        .filter(RefreshToken::token_hash.eq(SecretHash::of(token)))
        .first()
        .await?;
    if let Some(refresh_token) = refreshed {
        return Grant::query().find(refresh_token.oauth_grant_id).await;
    }
    let Some(access_token) = ApiToken::find_token(token).await? else {
        return Ok(None);
    };

    Grant::query()
        .filter(Grant::api_token_id.eq(access_token.id))
        .first()
        .await
}

/// The client that sent the request, authenticated as its kind asks: a confidential client with its secret, in the
/// `Authorization` header (`client_secret_basic`) or the form (`client_secret_post`), a public or document client by
/// its `client_id` alone (RFC 6749 §2.3, OAuth 2.1 §2.4), and a document client that offers `private_key_jwt` with an
/// assertion it signed, which it must when it offers nothing else. An assertion that doesn't hold is refused, never
/// served as no authentication (draft-ietf-oauth-client-id-metadata-document §5).
async fn authenticated_client(request: &Request, form: &Form) -> laravel::Result<Result<Client, OAuthError>> {
    let headers = request.headers().get_all(AUTHORIZATION);
    if headers.iter().nth(1).is_some() {
        return Ok(Err(OAuthError::InvalidRequest("Send one Authorization header.")));
    }
    let basic = match headers.iter().next() {
        Some(header) => match basic_credentials(header.as_bytes()) {
            Some(credentials) => Some(credentials),
            None => return Ok(Err(OAuthError::InvalidClient { basic: true })),
        },
        None => None,
    };
    let assertion = match (form.get("client_assertion_type"), form.get("client_assertion")) {
        (None, None) => None,
        (Some(ASSERTION_TYPE), Some(assertion)) if basic.is_none() && form.get("client_secret").is_none() => {
            Some(assertion)
        }
        _ => return Ok(Err(OAuthError::InvalidClient { basic: basic.is_some() })),
    };
    if let Some(assertion) = assertion {
        return asserted_client(assertion, form.get("client_id")).await;
    }
    let (client_id, secret) = match (basic, form.get("client_id"), form.get("client_secret")) {
        (Some(_), _, Some(_)) => {
            return Ok(Err(OAuthError::InvalidRequest(
                "Authenticate the client in one way: the Authorization header or the form.",
            )));
        }
        (Some((id, _)), Some(form_id), None) if id != form_id => {
            return Ok(Err(OAuthError::InvalidRequest(
                "The client_id differs from the Authorization header.",
            )));
        }
        (Some((id, secret)), _, None) => (id, Some(secret)),
        (None, Some(id), secret) => (id.to_owned(), secret.map(str::to_owned)),
        (None, None, _) => return Ok(Err(OAuthError::InvalidClient { basic: false })),
    };
    let failed = OAuthError::InvalidClient {
        basic: request.headers().contains_key(AUTHORIZATION),
    };

    let Some(client) = Client::named(&client_id).await? else {
        return Ok(Err(failed));
    };
    let proven = match (client.kind, secret) {
        (ClientKind::Confidential, Some(secret)) => client.has_secret(&secret),
        (ClientKind::Public, None) => true,
        (ClientKind::Document, None) => !client.requires_assertion,
        _ => false,
    };

    Ok(if proven { Ok(client) } else { Err(failed) })
}

/// The document client that signed `assertion`, named by its `iss` and, if sent, by `client_id` as well
/// (RFC 7521 §4.2).
async fn asserted_client(assertion: &str, client_id: Option<&str>) -> laravel::Result<Result<Client, OAuthError>> {
    let failed = OAuthError::InvalidClient { basic: false };
    let Some(assertion) = Assertion::parse(assertion) else {
        return Ok(Err(failed));
    };
    let Some(claimed) = assertion
        .client_id()
        .filter(|claimed| client_id.is_none_or(|id| id == *claimed))
    else {
        return Ok(Err(failed));
    };
    let Some(client) = Client::named(claimed).await? else {
        return Ok(Err(failed));
    };

    Ok(match crate::assertion::verify(&assertion, &client).await? {
        Ok(()) => Ok(client),
        Err(reason) => {
            tracing::info!(client_id = claimed, reason, "A client assertion is refused.");
            Err(failed)
        }
    })
}

/// The client's id and secret from `Basic` credentials, each form-encoded (RFC 6749 §2.3.1).
fn basic_credentials(header: &[u8]) -> Option<(String, String)> {
    let encoded = header.strip_prefix(b"Basic ")?;
    let decoded = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    let id = form_decoded(id)?;
    let secret = form_decoded(secret)?;

    (!id.is_empty() && !secret.is_empty()).then_some((id, secret))
}

/// `text` with its form encoding undone: `+` for a space, `%XX` for a byte.
fn form_decoded(text: &str) -> Option<String> {
    let pair = format!("x={text}");
    form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
}

/// The parameters of a form request, each sent once (RFC 6749 §3.2).
#[derive(Debug)]
struct Form(HashMap<String, String>);

impl Form {
    fn read(request: &Request) -> Result<Self, OAuthError> {
        let form_type = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|kind| kind.to_str().ok())
            .and_then(|kind| kind.split(';').next())
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
        if !form_type {
            return Err(OAuthError::InvalidRequest(
                "Send the parameters as application/x-www-form-urlencoded.",
            ));
        }
        let body = request.content().map_or(&[][..], |body| body.as_ref());
        let mut parameters = HashMap::new();
        for (name, value) in form_urlencoded::parse(body) {
            if parameters.insert(name.into_owned(), value.into_owned()).is_some() {
                return Err(OAuthError::InvalidRequest("Send each parameter once."));
            }
        }

        Ok(Self(parameters))
    }

    /// The parameter `name`; an empty one counts as missing (RFC 6749 §3.1).
    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str).filter(|value| !value.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials_are_form_encoded_and_both_present() {
        let header = |text: &str| format!("Basic {}", STANDARD.encode(text));

        assert_eq!(
            basic_credentials(header("oauth_a%3Ab:s+e%2Fc").as_bytes()),
            Some(("oauth_a:b".to_owned(), "s e/c".to_owned()))
        );
        assert_eq!(basic_credentials(header("only-id").as_bytes()), None);
        assert_eq!(basic_credentials(header(":secret").as_bytes()), None);
        assert_eq!(basic_credentials(b"Bearer abc"), None);
        assert_eq!(basic_credentials(b"Basic !!!"), None);
    }
}
