//! The authorization endpoint (RFC 6749 §4.1, OAuth 2.1 §4.1): a client sends a person's browser here, the person
//! signs in if they aren't, sees who asks for what, and allows it or not. Either way the browser goes back to the
//! client with a code or an error, and the server's issuer (RFC 9207).
//!
//! `GET /oauth/authorize` checks the request and shows the consent page; `POST /oauth/authorize` allows it with the
//! scopes the person kept; `DELETE /oauth/authorize` refuses it. A request whose client or redirect URI can't be
//! trusted is answered here and never sent anywhere (§4.1.2.1).
#![expect(
    clippy::missing_errors_doc,
    reason = "route handlers: their errors become HTTP responses, not something a caller handles"
)]

use std::collections::{BTreeMap, HashMap};

use laravel::cache;
use laravel::db;
use laravel::http::client::reqwest::Url;
use laravel::http::header::{CACHE_CONTROL, X_FRAME_OPTIONS};
#[cfg(feature = "ui")]
use laravel::inertia;
use laravel::lang;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use laravel_rust_api_tokens::Text;
use laravel_rust_support::random_token;
use serde::{Deserialize, Serialize};

use crate::attempt::CONFLICT_ATTEMPTS;
use crate::client::{Client, ClientKind};
use crate::document;
use crate::error::OAuthError;
use crate::grant::{self, Consent, Grant};
use crate::holders::{Holder, Holders, Person};
use crate::messages::{SCOPES_REQUIRED, TOO_MANY_GRANTS};
use crate::pkce;
use crate::scope;
use crate::settings::Settings;

/// Where the requests waiting for the person's answer are kept in the session, by their key.
const PENDING: &str = "oauth.authorizations";

/// How long a request waits for the person's answer.
const WAITS_MINUTES: i64 = 30;

/// How many requests wait at once: another site opening the page again and again replaces the oldest.
const MOST_WAITING: usize = 10;

/// How often one client (an IPv6 one by its /64) may open the consent page: a person connects an agent now and then,
/// a script that probes clients and redirect URIs or fetches client documents asks far more often.
const PAGES_PER_HOUR: u32 = 60;

/// How often one person may allow a request: each approval issues a code, and a session someone else got hold of
/// connects no more than a few agents.
const APPROVALS_PER_HOUR: u32 = 10;

/// A request the person hasn't answered yet, as the session keeps it between the page and the answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    client: i64,
    holder: Holder,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: String,
    resource: String,
    scopes: Vec<String>,
    asked_at: Timestamp,
    /// The issuer the request was made to: an answer sent under another host's is no answer to it.
    issuer: String,
}

/// The requests in `session` still waiting for an answer.
fn waiting(session: &Session) -> BTreeMap<String, Pending> {
    let since = laravel::now().minus(WAITS_MINUTES.minutes()).timestamp();

    session
        .get::<BTreeMap<String, Pending>>(PENDING)
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, pending)| pending.asked_at >= since)
        .collect()
}

fn keep_waiting(session: &Session, authorization: String, pending: Pending) {
    let mut waiting = waiting(session);
    waiting.insert(authorization, pending);
    while waiting.len() > MOST_WAITING {
        let oldest = waiting
            .iter()
            .min_by_key(|(_, pending)| pending.asked_at)
            .map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            waiting.remove(&oldest);
        }
    }
    session.put(PENDING, waiting);
}

/// Takes the request `authorization` out of `session`, as the answer under `issuer` to it; none when it isn't waiting
/// or was made to another issuer, which keeps waiting for its own answer.
fn answered(session: &Session, authorization: &str, issuer: &str) -> Option<Pending> {
    let mut waiting = waiting(session);
    if waiting.get(authorization)?.issuer != issuer {
        return None;
    }
    let pending = waiting.remove(authorization);
    session.put(PENDING, waiting);

    pending
}

/// Why a request is answered here instead of going back to its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthUntrusted"))]
#[serde(rename_all = "snake_case")]
pub(crate) enum Untrusted {
    /// A parameter is missing or sent twice, so the client can't be told apart.
    Malformed,
    /// No client of that id is registered or publishes a metadata document this server accepts.
    UnknownClient,
    /// The client may not be sent to that address.
    RedirectUri,
    /// The request waited too long or was answered already.
    Expired,
    /// The request of a client that describes itself is wrong in a way that would otherwise send the browser back
    /// to an address its publisher chose before the person saw the page.
    Refused,
}

/// `GET /oauth/authorize`: checks the client's request and asks the signed-in person.
pub async fn show(session: Session, request: Request) -> laravel::Result<Response> {
    let client = request.ip_network();
    rate_limit::attempt(&format!("oauth:authorize:{client}"), Limit::per_hour(PAGES_PER_HOUR)).await??;
    let settings = laravel::resolve::<Settings>().await?;
    let Some(query) = parameters(request.uri().query().unwrap_or_default()) else {
        return Ok(untrusted(&request, Untrusted::Malformed));
    };
    let Some(client_id) = query.get("client_id") else {
        return Ok(untrusted(&request, Untrusted::Malformed));
    };
    let holders = laravel::resolve::<Holders>().await?;
    // A client's document is fetched from its publisher and stored: only for someone who may consent, never for any
    // request that reaches this page.
    if document::is_document_url(client_id) && (holders.signed_in)(&request, &[]).await?.is_none() {
        return Ok(untrusted(&request, Untrusted::Refused));
    }
    let Some(client) = known_client(client_id).await? else {
        return Ok(untrusted(&request, Untrusted::UnknownClient));
    };
    let Some(redirect_uri) = query.get("redirect_uri").filter(|uri| client.may_redirect_to(uri)) else {
        return Ok(untrusted(&request, Untrusted::RedirectUri));
    };
    let back = Back {
        redirect_uri: redirect_uri.clone(),
        state: query.get("state").cloned(),
        issuer: settings.issuer(),
    };
    // Anyone may publish a client's document and its addresses: sending its errors back before the person saw this
    // page would turn a link to this server into a link to anywhere (RFC 9700 §4.11.2).
    let refuse = |error: OAuthError| {
        if client.kind == ClientKind::Document {
            Ok(untrusted(&request, Untrusted::Refused))
        } else {
            back.clone().with_error(&request, error)
        }
    };

    if query.get("response_type").map(String::as_str) != Some("code") {
        return refuse(OAuthError::UnsupportedResponseType);
    }
    let Some(code_challenge) = query
        .get("code_challenge")
        .filter(|challenge| pkce::is_challenge(challenge))
    else {
        return refuse(OAuthError::InvalidRequest("An S256 code_challenge is required."));
    };
    if query.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return refuse(OAuthError::InvalidRequest("The code_challenge_method must be S256."));
    }
    let resource = settings.resource();
    if query
        .get("resource")
        .is_some_and(|asked| !grant::is_resource(asked, &resource))
    {
        return refuse(OAuthError::InvalidTarget);
    }
    let scopes = match query.get("scope") {
        None => settings.scopes.clone(),
        Some(text) => match scope::parse(Some(text), &settings) {
            Some(scopes) if !scopes.is_empty() => scopes,
            _ => return refuse(OAuthError::InvalidScope),
        },
    };
    let Some(person) = (holders.signed_in)(&request, &scopes).await? else {
        return refuse(OAuthError::AccessDenied);
    };

    let authorization = random_token(32)?;
    keep_waiting(
        &session,
        authorization.clone(),
        Pending {
            client: client.id,
            holder: person.holder.clone(),
            redirect_uri: back.redirect_uri,
            state: back.state,
            code_challenge: code_challenge.clone(),
            resource,
            scopes: scope::names(&scopes),
            asked_at: laravel::now().timestamp(),
            issuer: settings.issuer(),
        },
    );
    let consent = ShownConsent::new(authorization, &client, redirect_uri, &scopes, &person, &settings)?;

    Ok(show_consent(&request, consent)
        .with_header(CACHE_CONTROL, "no-store")
        .with_header(X_FRAME_OPTIONS, "DENY"))
}

/// The client `client_id` names: a registered public one, or one described by its metadata document.
async fn known_client(client_id: &str) -> laravel::Result<Option<Client>> {
    if document::is_document_url(client_id) {
        return document::client(client_id).await;
    }

    Ok(Client::named(client_id)
        .await?
        .filter(|client| client.kind == ClientKind::Public))
}

/// The person's answer: the request it answers, and the scopes they kept.
#[laravel::input]
#[derive(Debug)]
#[validate(authenticated)]
pub struct Approval {
    /// The request, as the consent page names it.
    #[validate(required)]
    pub authorization: String,
    /// The names of the scopes the person allows, among those asked for that they may give.
    #[validate(distinct)]
    pub scopes: Option<Vec<String>>,
}

/// `POST /oauth/authorize`: the person allows the request with the scopes they kept; the browser goes back to the
/// client with a code.
pub async fn store(session: Session, input: ValidRequest<Approval>) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    let settings = laravel::resolve::<Settings>().await?;
    let issuer = settings.issuer();
    let Some(pending) = waiting(&session)
        .remove(&form.authorization)
        .filter(|pending| pending.issuer == issuer)
    else {
        return Ok(untrusted(&request, Untrusted::Expired));
    };
    let asked = scope::from_names(&pending.scopes, &settings);
    let holders = laravel::resolve::<Holders>().await?;
    let Some(person) = (holders.signed_in)(&request, &asked).await? else {
        return Ok(untrusted(&request, Untrusted::Expired));
    };
    if person.holder != pending.holder {
        return Ok(untrusted(&request, Untrusted::Expired));
    }
    let approvals = format!("oauth:approve:{}:{}", person.holder.kind, person.holder.id);
    rate_limit::attempt(&approvals, Limit::per_hour(APPROVALS_PER_HOUR)).await??;
    let Some(client) = Client::query().find(pending.client).await? else {
        return Ok(untrusted(&request, Untrusted::UnknownClient));
    };

    let kept: Vec<&str> = form.scopes.iter().flatten().map(String::as_str).collect();
    let scopes: Vec<_> = person
        .grantable
        .iter()
        .copied()
        .filter(|scope| kept.contains(&scope.name()))
        .collect();
    if scopes.is_empty() {
        invalid!(scopes => lang::get!(SCOPES_REQUIRED));
    }
    if Grant::count_lasting(&person.holder, person.tokens_valid_since).await? >= settings.max_grants_per_holder {
        invalid!(scopes => lang::get!(TOO_MANY_GRANTS));
    }
    // The session's copy of the request is read before either of two approvals sent at once writes it back, so the
    // cache decides which one answers it: the other gets no second code.
    let answering = format!("oauth:answered:{}", form.authorization);
    if !cache::add(&answering, true, WAITS_MINUTES.minutes()).await? {
        return Ok(untrusted(&request, Untrusted::Expired));
    }

    answered(&session, &form.authorization, &issuer);
    let consent = Consent {
        holder: person.holder,
        redirect_uri: pending.redirect_uri.clone(),
        code_challenge: pending.code_challenge,
        resource: pending.resource,
        scopes,
    };
    // The person as they stand now, held as a new password of theirs holds them: their sign-in changed since this
    // request read them, so it gives no code, or the change waits until the code is stored and then outdates it. It
    // starts again when the database ends it for a conflict, such as with a deletion that holds their codes already.
    let code = db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
        let standing = (holders.hold_person)(consent.holder.clone()).await?;
        if standing.is_none_or(|standing| !standing.may_use_tokens || standing.changed_after(person.tokens_valid_since))
        {
            return Ok(None);
        }

        Ok(Some(grant::issue_code(&client, consent.clone()).await?))
    })
    .await?;
    let Some(code) = code else {
        return Ok(untrusted(&request, Untrusted::Expired));
    };
    let back = Back {
        redirect_uri: pending.redirect_uri,
        state: pending.state,
        issuer,
    };

    back.to(&request, &[("code", code.expose())])
}

/// The request a refusal answers.
#[laravel::input]
#[derive(Debug)]
#[validate(authenticated)]
pub struct Refusal {
    /// The request, as the consent page names it.
    #[validate(required)]
    pub authorization: String,
}

/// `DELETE /oauth/authorize`: the person refuses; the browser goes back to the client with `access_denied`.
pub async fn destroy(session: Session, input: ValidRequest<Refusal>) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    let issuer = laravel::resolve::<Settings>().await?.issuer();
    let Some(pending) = answered(&session, &form.authorization, &issuer) else {
        return Ok(untrusted(&request, Untrusted::Expired));
    };
    let back = Back {
        redirect_uri: pending.redirect_uri,
        state: pending.state,
        issuer,
    };

    back.with_error(&request, OAuthError::AccessDenied)
}

/// The query's parameters, each sent once; none when one comes twice (RFC 6749 §3.1).
fn parameters(query: &str) -> Option<HashMap<String, String>> {
    let mut parameters = HashMap::new();
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        if parameters.insert(name.into_owned(), value.into_owned()).is_some() {
            return None;
        }
    }
    parameters.retain(|_, value: &mut String| !value.is_empty());

    Some(parameters)
}

/// Where the browser goes back to: the client's redirect URI, with its `state` and the server's issuer.
#[derive(Clone)]
struct Back {
    redirect_uri: String,
    state: Option<String>,
    issuer: String,
}

impl Back {
    fn with_error(self, request: &Request, error: OAuthError) -> laravel::Result<Response> {
        let mut parameters = vec![("error", error.code())];
        if let Some(description) = error.description() {
            parameters.push(("error_description", description));
        }

        self.to(request, &parameters)
    }

    /// The browser sent back to the client with `parameters`, the client's `state` and the server's issuer.
    fn to(self, request: &Request, parameters: &[(&str, &str)]) -> laravel::Result<Response> {
        let mut url = Url::parse(&self.redirect_uri).map_err(|_unparsable| laravel::abort(500))?;
        let mut query = url.query_pairs_mut();
        for (name, value) in parameters {
            query.append_pair(name, value);
        }
        if let Some(state) = &self.state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", &self.issuer);
        let location = query.finish().to_string();

        #[cfg(feature = "ui")]
        if request.headers().contains_key("x-inertia") {
            return Ok(inertia::location(location)?.into_response());
        }
        if request.wants_json() {
            return Ok(Json(RedirectTo { redirect_to: location }).into_response());
        }

        Ok(Redirect::to(location).into_response())
    }
}

/// Where a JSON client is to send the browser.
#[derive(Serialize)]
struct RedirectTo {
    redirect_to: String,
}

/// The answer to a request that can't go back to its client.
fn untrusted(request: &Request, reason: Untrusted) -> Response {
    #[cfg(feature = "ui")]
    if !request.wants_json() {
        return (StatusCode::BAD_REQUEST, ErrorPage { reason }.render()).into_response();
    }
    #[cfg(not(feature = "ui"))]
    let _ = request;

    (StatusCode::BAD_REQUEST, Json(UntrustedBody { error: reason })).into_response()
}

#[derive(Serialize)]
struct UntrustedBody {
    error: Untrusted,
}

/// The page of a request that can't go back to its client.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/oauth/authorize/Error")]
struct ErrorPage {
    /// Why the request is answered here.
    reason: Untrusted,
}

/// The consent page.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/oauth/authorize/Show")]
struct ShowPage {
    /// Who asks, where the browser goes afterwards, and for what.
    consent: ShownConsent,
}

/// What the consent page shows: who asks, where the browser goes afterwards, and for what.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthConsent"))]
pub(crate) struct ShownConsent {
    /// The request's key, which the answer sends back.
    authorization: String,
    /// The client that asks.
    client: ShownClient,
    /// The host the browser goes back to.
    redirect_host: String,
    /// Whether it goes back to an address on this device, as a local agent's `http://127.0.0.1`.
    redirects_to_this_device: bool,
    /// The scopes, in the order the application declared them.
    scopes: Vec<OfferedScope>,
    /// Where approving posts to.
    approve: String,
    /// Where denying sends `DELETE` to.
    deny: String,
}

/// The client that asks, as the consent page names it.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthShownClient"))]
struct ShownClient {
    /// The client's name, as it calls itself.
    name: String,
    /// For a client described by its metadata document, the host that published it: what can be trusted about it.
    host: Option<String>,
    /// How it proves itself.
    kind: ClientKind,
}

/// A scope the agent asks for, ticked when the person may give it and the application ticks it for new tokens.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "OauthOfferedScope"))]
struct OfferedScope {
    /// The scope as a client asks for it, such as `profile`.
    name: &'static str,
    /// What people read, in English, such as "Read notes": the page translates it.
    #[cfg_attr(feature = "typescript", ts(type = "string"))]
    label: Text,
    /// Ticked when the page opens: asked for, the person may give it, and the application ticks it for new tokens.
    checked: bool,
    /// Whether the person may give it at all.
    available: bool,
}

impl ShownConsent {
    fn new(
        authorization: String,
        client: &Client,
        redirect_uri: &str,
        scopes: &[laravel_rust_api_tokens::Ability],
        person: &Person,
        settings: &Settings,
    ) -> laravel::Result<Self> {
        let redirect = Url::parse(redirect_uri).map_err(|_unparsable| laravel::abort(500))?;

        Ok(Self {
            authorization,
            client: ShownClient {
                name: client.name.clone(),
                host: (client.kind == ClientKind::Document)
                    .then(|| document::host(&client.client_id))
                    .flatten(),
                kind: client.kind,
            },
            redirect_host: redirect.host_str().unwrap_or_default().to_owned(),
            redirects_to_this_device: redirect.scheme() == "http",
            scopes: scope::declared_order(scopes, settings)
                .into_iter()
                .map(|scope| {
                    let available = person.grantable.contains(&scope);
                    OfferedScope {
                        name: scope.name(),
                        label: scope.label(),
                        checked: available && scope.is_preselected(),
                        available,
                    }
                })
                .collect(),
            approve: route!(store)?,
            deny: route!(destroy)?,
        })
    }
}

fn show_consent(request: &Request, consent: ShownConsent) -> Response {
    #[cfg(feature = "ui")]
    if !request.wants_json() {
        return ShowPage { consent }.render().into_response();
    }
    #[cfg(not(feature = "ui"))]
    let _ = request;

    Json(consent).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parameter_sent_twice_makes_the_request_malformed_and_empty_ones_count_as_missing() {
        assert_eq!(parameters("a=1&a=2"), None);
        let read = parameters("client_id=x&state=&scope=a%20b").unwrap_or_default();
        assert_eq!(read.get("client_id").map(String::as_str), Some("x"));
        assert_eq!(read.get("state"), None);
        assert_eq!(read.get("scope").map(String::as_str), Some("a b"));
    }
}
