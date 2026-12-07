//! The errors of the token and revocation endpoints as OAuth writes them (RFC 6749 §5.2), and those an authorization
//! request sends back to its client (§4.1.2.1).

use laravel::http::header::{CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE};
use laravel::prelude::*;
use serde::Serialize;

/// What went wrong, as a client is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OAuthError {
    InvalidRequest(&'static str),
    /// The client couldn't be authenticated; `basic` when it tried with the `Authorization` header, which is then
    /// asked for again.
    InvalidClient {
        basic: bool,
    },
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    InvalidTarget,
    AccessDenied,
    UnsupportedResponseType,
}

#[derive(Serialize)]
struct Body {
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<&'static str>,
}

impl OAuthError {
    /// The error's code.
    pub(crate) fn code(self) -> &'static str {
        match self {
            OAuthError::InvalidRequest(_) => "invalid_request",
            OAuthError::InvalidClient { .. } => "invalid_client",
            OAuthError::InvalidGrant => "invalid_grant",
            OAuthError::UnauthorizedClient => "unauthorized_client",
            OAuthError::UnsupportedGrantType => "unsupported_grant_type",
            OAuthError::InvalidScope => "invalid_scope",
            OAuthError::InvalidTarget => "invalid_target",
            OAuthError::AccessDenied => "access_denied",
            OAuthError::UnsupportedResponseType => "unsupported_response_type",
        }
    }

    /// What a developer reads about it, in English: it is for the client's logs, not for people.
    pub(crate) fn description(self) -> Option<&'static str> {
        match self {
            OAuthError::InvalidRequest(description) => Some(description),
            _ => None,
        }
    }

    /// The answer of the token or revocation endpoint: `401` for a client that couldn't be authenticated, `400`
    /// otherwise, never cached.
    pub(crate) fn into_response(self) -> Response {
        let body = Body {
            error: self.code(),
            error_description: self.description(),
        };
        let status = match self {
            OAuthError::InvalidClient { .. } => StatusCode::UNAUTHORIZED,
            _ => StatusCode::BAD_REQUEST,
        };
        let response = (status, Json(body))
            .into_response()
            .with_header(CACHE_CONTROL, "no-store")
            .with_header(PRAGMA, "no-cache");

        match self {
            OAuthError::InvalidClient { basic: true } => {
                response.with_header(WWW_AUTHENTICATE, r#"Basic realm="oauth""#)
            }
            _ => response,
        }
    }
}
