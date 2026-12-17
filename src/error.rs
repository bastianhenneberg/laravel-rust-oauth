//! The errors of the token and revocation endpoints as OAuth writes them (RFC 6749 §5.2), and those an authorization
//! request sends back to its client (§4.1.2.1).

use laravel::http::header::{CACHE_CONTROL, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE};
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
    /// The database ended the request's transaction again and again for a conflict with another at the same time, such
    /// as a deadlock: sending it once more works.
    TemporarilyUnavailable,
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
            OAuthError::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }

    /// What a developer reads about it, in English: it is for the client's logs, not for people.
    pub(crate) fn description(self) -> Option<&'static str> {
        match self {
            OAuthError::InvalidRequest(description) => Some(description),
            OAuthError::TemporarilyUnavailable => {
                Some("Another request was being answered at the same moment; send this one again.")
            }
            _ => None,
        }
    }

    /// The answer of the token or revocation endpoint: `401` for a client that couldn't be authenticated, `503` with
    /// `Retry-After` for one to send again, `400` otherwise, never cached.
    pub(crate) fn into_response(self) -> Response {
        let body = Body {
            error: self.code(),
            error_description: self.description(),
        };
        let status = match self {
            OAuthError::InvalidClient { .. } => StatusCode::UNAUTHORIZED,
            OAuthError::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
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
            OAuthError::TemporarilyUnavailable => response.with_header(RETRY_AFTER, "1"),
            _ => response,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_to_send_again_is_a_503_with_retry_after() {
        let response = OAuthError::TemporarilyUnavailable.into_response();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[RETRY_AFTER], "1");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(OAuthError::TemporarilyUnavailable.code(), "temporarily_unavailable");
    }
}
