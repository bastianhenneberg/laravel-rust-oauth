//! What a client may do for whom: a person's consent, exchanged for tokens once, kept fresh with refresh tokens that
//! rotate on every use, and ended at once by whoever looks after it.

use std::fmt;

use laravel::db::{self, Driver, Json};
use laravel::http::client::reqwest::Url;
use laravel::model::{create, model, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_api_tokens::{Ability, ApiToken};
use laravel_rust_support::is_transaction_conflict;
use serde::Serialize;

use crate::attempt::{Attempt, CONFLICT_ATTEMPTS};
use crate::client::{Client, ClientKind};
use crate::error::OAuthError;
use crate::events::{AccessGranted, GrantRevoked, RevokedBecause};
use crate::holders::{Holder, Holders, Issue, Issued, Issuer, Refused, Services};
use crate::pkce;
use crate::scope;
use crate::secret::{self, PlainSecret, SecretHash};
use crate::settings::Settings;

/// How an authorization code begins.
const CODE_PREFIX: &str = "oauth_ac_";
/// How a refresh token begins.
const REFRESH_PREFIX: &str = "oauth_rt_";
/// How long an authorization code may be exchanged (RFC 9700 §4.2.1 asks for a short time).
const CODE_SECONDS: i64 = 60;

/// What a client may do for a holder: the scopes, the one resource its tokens open, and its access token.
///
/// A person's consent is one grant each time, so two machines with the same agent are two grants; a
/// confidential client has one grant for its holder.
#[model(table = "oauth_grants")]
pub struct Grant {
    /// Its key.
    pub id: i64,
    /// The client's key.
    pub oauth_client_id: i64,
    /// What kind of holder the client acts for.
    pub holder_type: String,
    /// Whom it acts for, among holders of that kind.
    pub holder_id: i64,
    /// The one resource its tokens open, such as the MCP endpoint.
    pub resource: String,
    /// The names of the scopes granted; a token gets those its holder may still give.
    pub scopes: Json<Vec<String>>,
    /// The API token the client holds now, when it has one.
    pub api_token_id: Option<i64>,
    /// When it ends at the latest, whatever its refresh tokens say.
    pub expires_at: Timestamp,
    /// When it was given.
    pub created_at: Timestamp,
    /// When it last changed, such as by a refresh.
    pub updated_at: Timestamp,
}

#[model(table = "oauth_authorization_codes")]
pub(crate) struct AuthorizationCode {
    pub(crate) id: i64,
    #[serde(skip)]
    code_hash: SecretHash,
    pub(crate) oauth_client_id: i64,
    pub(crate) holder_type: String,
    pub(crate) holder_id: i64,
    pub(crate) redirect_uri: String,
    pub(crate) code_challenge: String,
    pub(crate) resource: String,
    pub(crate) scopes: Json<Vec<String>>,
    pub(crate) expires_at: Timestamp,
    pub(crate) used_at: Option<Timestamp>,
    pub(crate) oauth_grant_id: Option<i64>,
    pub(crate) created_at: Timestamp,
    pub(crate) updated_at: Timestamp,
}

#[model(table = "oauth_refresh_tokens")]
pub(crate) struct RefreshToken {
    pub(crate) id: i64,
    #[serde(skip)]
    token_hash: SecretHash,
    pub(crate) oauth_grant_id: i64,
    pub(crate) expires_at: Timestamp,
    pub(crate) rotated_at: Option<Timestamp>,
    pub(crate) created_at: Timestamp,
    pub(crate) updated_at: Timestamp,
}

/// A successful answer of the token endpoint (RFC 6749 §5.1). It holds the tokens, so its debug output leaves them
/// out.
#[derive(Serialize)]
pub(crate) struct Tokens {
    access_token: String,
    token_type: &'static str,
    expires_in: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    scope: String,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// The answer of a grant: tokens, or what OAuth tells the client went wrong.
pub(crate) type Answer = laravel::Result<Result<Tokens, OAuthError>>;

/// What a person allowed on the consent page, to be exchanged for tokens with the code it gets.
#[derive(Debug, Clone)]
pub(crate) struct Consent {
    pub(crate) holder: Holder,
    pub(crate) redirect_uri: String,
    pub(crate) code_challenge: String,
    pub(crate) resource: String,
    pub(crate) scopes: Vec<Ability>,
}

/// A new authorization code for `client` and what the person allowed.
pub(crate) async fn issue_code(client: &Client, consent: Consent) -> laravel::Result<PlainSecret> {
    let (code, code_hash) = secret::generate(CODE_PREFIX)?;
    create!(AuthorizationCode {
        code_hash,
        oauth_client_id: client.id,
        holder_type: consent.holder.kind,
        holder_id: consent.holder.id,
        redirect_uri: consent.redirect_uri,
        code_challenge: consent.code_challenge,
        resource: consent.resource,
        scopes: Json(scope::names(&consent.scopes)),
        expires_at: laravel::now().checked_add(CODE_SECONDS.seconds())?.timestamp(),
        used_at: None,
        oauth_grant_id: None,
    })
    .await?;

    Ok(code)
}

/// What a client sends to exchange a code (RFC 6749 §4.1.3, RFC 7636 §4.5, RFC 8707 §2.2).
pub(crate) struct Exchange<'a> {
    pub(crate) code: &'a str,
    pub(crate) redirect_uri: Option<&'a str>,
    pub(crate) verifier: Option<&'a str>,
    pub(crate) resource: Option<&'a str>,
}

/// `grant_type=authorization_code`: the code becomes a grant with an access and a refresh token. A code used before
/// ends the grant it gave (RFC 9700 §4.2.4).
pub(crate) async fn exchange(client: &Client, asked: Exchange<'_>) -> Answer {
    let settings = laravel::resolve::<Settings>().await?;
    let holders = *laravel::resolve::<Holders>().await?;

    // Read before the transaction, for whom it holds first: the person, as a new password of theirs does.
    let Some(seen) = AuthorizationCode::query()
        .filter(AuthorizationCode::code_hash.eq(SecretHash::of(asked.code)))
        .filter(AuthorizationCode::oauth_client_id.eq(client.id))
        .first()
        .await?
    else {
        return Ok(Err(OAuthError::InvalidGrant));
    };
    let holder = Holder {
        kind: seen.holder_type,
        id: seen.holder_id,
    };

    // MySQL and MariaDB lock the gap where a person's first grant would go: two first codes exchanged at once each take
    // that lock, and each waits for the other to insert. The database ends one of them, which starts again and counts
    // the other's grant.
    let exchanged = Box::pin(db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
        let Some(standing) = (holders.hold_person)(holder.clone()).await? else {
            return Ok(Err(OAuthError::InvalidGrant.into()));
        };
        let Some(mut code) = AuthorizationCode::query()
            .filter(AuthorizationCode::code_hash.eq(SecretHash::of(asked.code)))
            .filter(AuthorizationCode::oauth_client_id.eq(client.id))
            .lock_for_update()
            .first()
            .await?
        else {
            return Ok(Err(OAuthError::InvalidGrant.into()));
        };
        if code.used_at.is_some() {
            return Ok(Err(NotExchanged::UsedBefore {
                gave: code.oauth_grant_id,
            }));
        }
        if !code.expires_at.is_future() || asked.redirect_uri != Some(code.redirect_uri.as_str()) {
            return Ok(Err(OAuthError::InvalidGrant.into()));
        }
        if !asked
            .verifier
            .is_some_and(|verifier| pkce::verifies(verifier, &code.code_challenge))
        {
            return Ok(Err(OAuthError::InvalidGrant.into()));
        }
        if asked
            .resource
            .is_some_and(|resource| !is_resource(resource, &code.resource))
        {
            return Ok(Err(OAuthError::InvalidTarget.into()));
        }

        // Asked again here, under the lock: several pages answered at once each passed the count before any of them
        // was exchanged.
        if Grant::count_lasting_locked(&holder, standing.tokens_valid_since).await? >= settings.max_grants_per_holder {
            return Ok(Err(OAuthError::InvalidGrant.into()));
        }
        let scopes = scope::from_names(&code.scopes.0, &settings);
        let given_at = code.created_at;
        let Ok(grant) = start(
            client,
            holder.clone(),
            &code.resource,
            &scopes,
            &settings,
            holders.people,
            given_at,
        )
        .await?
        else {
            return Ok(Err(OAuthError::InvalidGrant.into()));
        };
        update!(code {
            used_at: Some(laravel::now().timestamp()),
            oauth_grant_id: Some(grant.grant.id),
        })
        .await?;

        Ok(Ok(grant.tokens(&settings, true).await?))
    }))
    .await;

    let answer = match exchanged {
        Ok(Ok(tokens)) => Ok(Ok(tokens)),
        Ok(Err(NotExchanged::Refused(refused))) => Ok(Err(refused)),
        Ok(Err(NotExchanged::UsedBefore { gave })) => end_grant_of_a_used_code(gave)
            .await
            .map(|()| Err(OAuthError::InvalidGrant)),
        Err(error) => Err(error),
    };

    match answer {
        Err(error) if is_a_conflict(&error) => Ok(Err(OAuthError::TemporarilyUnavailable)),
        answer => answer,
    }
}

/// Why a code gave no tokens.
enum NotExchanged {
    Refused(OAuthError),
    /// The code was used before, for the grant `gave` names while it lasts.
    UsedBefore {
        gave: Option<i64>,
    },
}

impl From<OAuthError> for NotExchanged {
    fn from(refused: OAuthError) -> Self {
        Self::Refused(refused)
    }
}

/// Ends the grant a used code `gave`, as the code came again.
///
/// Without the code's lock: a grant that ends locks its token first and its code last, as deleting it clears the code's
/// reference to it. Only for a code found used under that lock: one refused for another reason may be exchanged rightly
/// since.
async fn end_grant_of_a_used_code(gave: Option<i64>) -> laravel::Result<()> {
    let Some(gave) = gave else {
        return Ok(());
    };
    let Some(grant) = Grant::query().find(gave).await? else {
        return Ok(());
    };
    grant.revoke(RevokedBecause::CodeReused).await?;

    Ok(())
}

/// Whether the database ended the transaction for a conflict with another at the same time: a deadlock, a
/// serialization failure, a lock it waited for in vain, a row changed since it was read (MySQL and MariaDB) or a
/// database busy or locked (SQLite). The same errors [`db::transaction_with_attempts`] runs again for.
fn is_a_conflict(error: &laravel::Error) -> bool {
    error
        .downcast_ref::<db::DatabaseError>()
        .and_then(db::DatabaseError::as_server_error)
        .is_some_and(|server| is_transaction_conflict(server.code.as_deref(), server.mysql_errno))
}

/// `grant_type=client_credentials`: a confidential client gets a token for its own holder, as far as the holder may
/// give the scopes. It holds one token at a time: a new one ends the one before, and it gets no refresh token
/// (RFC 6749 §4.4.3).
pub(crate) async fn client_credentials(client: &Client, scopes: Vec<Ability>, resource: &str) -> Answer {
    let settings = laravel::resolve::<Settings>().await?;
    let holders = *laravel::resolve::<Holders>().await?;
    let (Some(holder), Some(services)) = (client.holder(), holders.services) else {
        return Ok(Err(OAuthError::UnauthorizedClient));
    };

    let mut conflicts = 0;
    loop {
        let attempt = Box::pin(client_credentials_once(
            client, &holder, services, &scopes, resource, &settings,
        ))
        .await;
        if let Some(answer) = answered(attempt, &mut conflicts)? {
            return Ok(answer);
        }
    }
}

/// One attempt of [`client_credentials`].
async fn client_credentials_once(
    client: &Client,
    holder: &Holder,
    services: Services,
    scopes: &[Ability],
    resource: &str,
    settings: &Settings,
) -> laravel::Result<Attempt<Result<Tokens, OAuthError>>> {
    // Read before the transaction: on MySQL and MariaDB its first plain read fixes what it sees, and a first
    // request has to see what was stored once it holds the client's row.
    let seen = Grant::query()
        .filter(Grant::oauth_client_id.eq(client.id))
        .first()
        .await?;
    Box::pin(db::transaction(async |_| {
        // The holder first, as a new password or switching it off locks it. A holder that went takes its clients
        // along: then this client is gone too, which is what it is told.
        if (services.hold)(holder.clone()).await?.is_none() {
            let gone = Client::query()
                .find(client.id)
                .await?
                .is_none_or(|current| current.secret_hash != client.secret_hash);
            return Ok(Attempt::Done(Err(if gone {
                OAuthError::InvalidClient { basic: false }
            } else {
                OAuthError::UnauthorizedClient
            })));
        }
        let held = match seen {
            Some(seen) => match Grant::hold(seen).await? {
                Some(Held {
                    grant,
                    with_its_token: true,
                }) => Some(grant),
                // Its token went while this waited for it: another request replaced it, or the grant ended.
                _ => return Ok(Attempt::Again),
            },
            None => None,
        };
        // The client's row comes after its grant. Its secret is read again, so a request with the secret it had a
        // moment ago gets nothing: a new secret ends the client's grants first. Without a grant the row is the
        // lock, as two first requests at once would otherwise each start one.
        let current = if held.is_some() {
            Client::query().find(client.id).await?
        } else {
            Client::query().lock_for_update().find(client.id).await?
        };
        if current.is_none_or(|current| current.secret_hash != client.secret_hash) {
            return Ok(Attempt::Done(Err(OAuthError::InvalidClient { basic: false })));
        }
        if held.is_none()
            && Grant::query()
                .filter(Grant::oauth_client_id.eq(client.id))
                .exists()
                .await?
        {
            return Ok(Attempt::Again);
        }
        let started = match held {
            Some(grant) if grant.resource == resource && grant.expires_at.is_future() => {
                // The client proves itself with its secret on every request, not with the grant it was given
                // before.
                let issue = Issue {
                    given_at: laravel::now().timestamp(),
                    ..grant.issue(client, scopes, settings)
                };
                match (services.issue)(holder.clone(), issue).await? {
                    Ok(issued) => {
                        let mut started = Started { grant, issued };
                        started.hold_new_token().await?;
                        Ok(started)
                    }
                    Err(refused) => Err(refused),
                }
            }
            held => {
                if let Some(grant) = held {
                    grant.end_quietly().await?;
                }
                let now = laravel::now().timestamp();
                start(client, holder.clone(), resource, scopes, settings, services.issue, now).await?
            }
        };
        let started = match started {
            Ok(started) => started,
            // The client proved who it is, but acts for a holder that may no longer use tokens: it may not use
            // this grant (RFC 6749 §5.2). Not `invalid_client`, which would send its operator after a secret that
            // is right, nor `invalid_scope`, which would have it ask for other scopes.
            Err(Refused::Holder | Refused::Older) => {
                return Ok(Attempt::Done(Err(OAuthError::UnauthorizedClient)));
            }
            Err(Refused::Scopes) => return Ok(Attempt::Done(Err(OAuthError::InvalidScope))),
        };

        Ok(Attempt::Done(Ok(started.tokens(settings, false).await?)))
    }))
    .await
}

/// The answer a token request's `attempt` came to, or `None` when it starts again. One the database ended for a
/// conflict starts again as well, as an exchange does: on MySQL and MariaDB a deletion that finds a token through its
/// holder and a request that locked it by its key can each hold half of the same row. After [`CONFLICT_ATTEMPTS`]
/// conflicts the client hears `temporarily_unavailable`.
fn answered(
    attempt: laravel::Result<Attempt<Result<Tokens, OAuthError>>>,
    conflicts: &mut u32,
) -> laravel::Result<Option<Result<Tokens, OAuthError>>> {
    match attempt {
        Ok(Attempt::Done(answer)) => Ok(Some(answer)),
        Ok(Attempt::Again) => Ok(None),
        Err(error) if is_a_conflict(&error) => {
            *conflicts += 1;
            Ok((*conflicts == CONFLICT_ATTEMPTS).then_some(Err(OAuthError::TemporarilyUnavailable)))
        }
        Err(error) => Err(error),
    }
}

/// What a client sends to refresh its tokens (RFC 6749 §6).
pub(crate) struct Refresh<'a> {
    pub(crate) token: &'a str,
    pub(crate) scopes: Option<Vec<Ability>>,
    pub(crate) resource: Option<&'a str>,
}

/// `grant_type=refresh_token`: new tokens for the grant, the old ones end. A refresh token that comes back after it
/// was used ends the whole grant (OAuth 2.1 §4.3.1).
pub(crate) async fn refresh(client: &Client, asked: Refresh<'_>) -> Answer {
    let settings = laravel::resolve::<Settings>().await?;
    let holders = *laravel::resolve::<Holders>().await?;

    let mut conflicts = 0;
    loop {
        let attempt = Box::pin(refresh_once(client, &asked, holders, &settings)).await;
        if let Some(answer) = answered(attempt, &mut conflicts)? {
            return Ok(answer);
        }
    }
}

/// One attempt of [`refresh`].
async fn refresh_once(
    client: &Client,
    asked: &Refresh<'_>,
    holders: Holders,
    settings: &Settings,
) -> laravel::Result<Attempt<Result<Tokens, OAuthError>>> {
    let Some(seen) = RefreshToken::query()
        .filter(RefreshToken::token_hash.eq(SecretHash::of(asked.token)))
        .first()
        .await?
    else {
        return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
    };
    let Some(grant) = Grant::query().find(seen.oauth_grant_id).await? else {
        return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
    };
    if grant.oauth_client_id != client.id {
        return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
    }
    Box::pin(db::transaction(async |_| {
        if (holders.hold_person)(grant.holder()).await?.is_none() {
            return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
        }
        let grant = match Grant::hold(grant).await? {
            Some(Held {
                grant,
                with_its_token: true,
            }) => grant,
            Some(_) => return Ok(Attempt::Again),
            None => return Ok(Attempt::Done(Err(OAuthError::InvalidGrant))),
        };
        let Some(mut presented) = RefreshToken::query().lock_for_update().find(seen.id).await? else {
            return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
        };
        if presented.rotated_at.is_some() {
            grant.revoke(RevokedBecause::RefreshTokenReused).await?;
            return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
        }
        if !presented.expires_at.is_future() || !grant.expires_at.is_future() {
            return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
        }
        if asked
            .resource
            .is_some_and(|resource| !is_resource(resource, &grant.resource))
        {
            return Ok(Attempt::Done(Err(OAuthError::InvalidTarget)));
        }
        let granted = scope::from_names(&grant.scopes.0, settings);
        let scopes = match &asked.scopes {
            Some(asked) if !asked.iter().all(|scope| granted.contains(scope)) => {
                return Ok(Attempt::Done(Err(OAuthError::InvalidScope)));
            }
            Some(asked) => asked.clone(),
            None => granted,
        };

        let issue = grant.issue(client, &scopes, settings);
        let issued = match (holders.people)(grant.holder(), issue).await? {
            Ok(issued) => issued,
            Err(Refused::Older) => {
                grant.revoke(RevokedBecause::CredentialsChanged).await?;
                return Ok(Attempt::Done(Err(OAuthError::InvalidGrant)));
            }
            Err(_) => return Ok(Attempt::Done(Err(OAuthError::InvalidGrant))),
        };
        update!(presented {
            rotated_at: Some(laravel::now().timestamp()),
        })
        .await?;
        let mut started = Started { grant, issued };
        started.hold_new_token().await?;

        Ok(Attempt::Done(Ok(started.tokens(settings, true).await?)))
    }))
    .await
}

/// A grant under its locks.
struct Held {
    grant: Grant,
    /// Whether the access token the grant holds was locked before the grant, as [`Grant::hold`] locks them.
    with_its_token: bool,
}

/// A grant with the access token just issued for it.
struct Started {
    grant: Grant,
    issued: Issued,
}

/// A new grant for `holder` with its first access token, or why the holder gets none.
async fn start(
    client: &Client,
    holder: Holder,
    resource: &str,
    scopes: &[Ability],
    settings: &Settings,
    issuer: Issuer,
    given_at: Timestamp,
) -> laravel::Result<Result<Started, Refused>> {
    let issue = Issue {
        name: client.name.clone(),
        scopes: scopes.to_vec(),
        resource: resource.to_owned(),
        minutes: settings.access_token_minutes,
        given_at,
    };
    let first = match issuer(holder.clone(), issue).await? {
        Ok(first) => first,
        Err(refused) => return Ok(Err(refused)),
    };
    let expires_at = laravel::now()
        .checked_add(i64::from(settings.grant_days).days())?
        .timestamp();
    let grant = create!(Grant {
        oauth_client_id: client.id,
        holder_type: holder.kind,
        holder_id: holder.id,
        resource,
        scopes: Json(scope::names(&first.scopes)),
        api_token_id: Some(first.token.token.id),
        expires_at,
    })
    .await?;
    AccessGranted {
        grant_id: grant.id,
        client_id: client.client_id.clone(),
        client_name: client.name.clone(),
        holder_type: grant.holder_type.clone(),
        holder_id: grant.holder_id,
        scopes: grant.scopes.0.clone(),
        resource: grant.resource.clone(),
        expires_at,
    }
    .dispatch()
    .await?;

    Ok(Ok(Started { grant, issued: first }))
}

impl AuthorizationCode {
    /// The keys of the unused codes given to the clients `ids` names, to lock with [`hold_unused`](Self::hold_unused).
    /// Read without a lock: MySQL and MariaDB lock every row a locking read looks at, the used codes too.
    pub(crate) async fn unused_of(ids: &[i64]) -> laravel::Result<Vec<i64>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let codes = AuthorizationCode::query()
            .filter(AuthorizationCode::oauth_client_id.is_in(ids))
            .filter(AuthorizationCode::used_at.is_null())
            .get()
            .await?;

        Ok(codes.iter().map(|code| code.id).collect())
    }

    /// Locks the codes `seen` names, by their keys, and returns whether all of them that are left are still unused.
    /// Before anything else a change of their clients locks: an exchange locks its code first and its client's row
    /// last, for the grant it starts, and deleting a client takes its codes along.
    ///
    /// Not the used ones: a grant that ends holds its token when it clears its code's reference to it.
    pub(crate) async fn hold_unused(seen: &[i64]) -> laravel::Result<bool> {
        if seen.is_empty() {
            return Ok(true);
        }
        let codes = AuthorizationCode::query()
            .filter(AuthorizationCode::id.is_in(seen))
            .order_by(AuthorizationCode::id)
            .lock_for_update()
            .get()
            .await?;

        Ok(codes.iter().all(|code| code.used_at.is_none()))
    }

    /// Whether the clients `ids` names have no unused code besides `held`, the ones [`hold_unused`](Self::hold_unused)
    /// locked.
    pub(crate) async fn are_held(held: &[i64], ids: &[i64]) -> laravel::Result<bool> {
        if ids.is_empty() {
            return Ok(true);
        }
        let others = AuthorizationCode::query()
            .filter(AuthorizationCode::oauth_client_id.is_in(ids))
            .filter(AuthorizationCode::used_at.is_null())
            .filter(AuthorizationCode::id.is_not_in(held))
            .exists()
            .await?;

        Ok(!others)
    }
}

impl Started {
    /// Makes the token just issued the grant's, and revokes the one it held before.
    async fn hold_new_token(&mut self) -> laravel::Result<()> {
        let before = self.grant.api_token_id;
        let grant = &mut self.grant;
        update!(grant {
            api_token_id: Some(self.issued.token.token.id),
        })
        .await?;
        revoke_token(before).await
    }

    /// The answer with the access token and, for a person's grant, a new refresh token that lives 30 days without
    /// use, never past the grant.
    async fn tokens(&self, settings: &Settings, with_refresh_token: bool) -> laravel::Result<Tokens> {
        let refresh_token = if with_refresh_token {
            let (plain, token_hash) = secret::generate(REFRESH_PREFIX)?;
            let idle = laravel::now()
                .checked_add(i64::from(settings.refresh_token_idle_days).days())?
                .timestamp();
            create!(RefreshToken {
                token_hash,
                oauth_grant_id: self.grant.id,
                expires_at: idle.min(self.grant.expires_at),
                rotated_at: None,
            })
            .await?;
            Some(plain.expose().to_owned())
        } else {
            None
        };

        Ok(Tokens {
            access_token: self.issued.token.plain_text_token.expose().to_owned(),
            token_type: "Bearer",
            expires_in: settings.access_token_minutes * 60,
            refresh_token,
            scope: scope::to_text(&self.issued.scopes),
        })
    }
}

impl Grant {
    /// Whom the client acts for.
    pub(crate) fn holder(&self) -> Holder {
        Holder {
            kind: self.holder_type.clone(),
            id: self.holder_id,
        }
    }

    fn issue(&self, client: &Client, scopes: &[Ability], settings: &Settings) -> Issue {
        Issue {
            name: client.name.clone(),
            scopes: scopes.to_vec(),
            resource: self.resource.clone(),
            minutes: settings.access_token_minutes,
            given_at: self.created_at,
        }
    }

    /// The grants `holder` gave that still last, newest first.
    pub(crate) async fn given_by(holder: &Holder, valid_since: Option<Timestamp>) -> laravel::Result<Vec<Self>> {
        Self::lasting(holder, valid_since)
            .order_by(Grant::id.desc())
            .get()
            .await
    }

    /// How many grants `holder` gave that still last.
    pub(crate) async fn count_lasting(holder: &Holder, valid_since: Option<Timestamp>) -> laravel::Result<u64> {
        Self::lasting(holder, valid_since).count().await
    }

    /// [`count_lasting`](Self::count_lasting), under a lock that makes every other grant for `holder` wait until this
    /// transaction ends. Postgres takes an advisory lock for the holder, which also holds while they have no grant yet;
    /// MySQL and MariaDB lock the holder's grants, with their tokens first, and the gap where a new one would go;
    /// SQLite lets one transaction write at a time.
    pub(crate) async fn count_lasting_locked(holder: &Holder, valid_since: Option<Timestamp>) -> laravel::Result<u64> {
        let lasting = Self::lasting(holder, valid_since);
        match db::default_connection()?.driver() {
            Driver::Postgres => {
                let key = format!("oauth_grants:{}:{}", holder.kind, holder.id);
                db::query!("SELECT pg_advisory_xact_lock(hashtextextended({key}, 0))")
                    .statement()
                    .await?;
                lasting.count().await
            }
            Driver::MySql | Driver::MariaDb => {
                // By their keys and in the order a grant that ends takes them: the count alone would find each grant
                // through its holder's index and lock it there first, where the grant's end comes last.
                let given = Grant::query()
                    .filter(Grant::holder_type.eq(holder.kind.as_str()))
                    .filter(Grant::holder_id.eq(holder.id))
                    .get()
                    .await?;
                Self::hold_all(&given).await?;
                lasting.lock_for_update().count().await
            }
            Driver::Sqlite => lasting.count().await,
        }
    }

    /// The grants of `holder` that neither expired nor were given before `valid_since`, when its credentials last
    /// changed: those give no token any more, and the first refresh ends them.
    fn lasting(holder: &Holder, valid_since: Option<Timestamp>) -> db::Builder<Self> {
        Grant::query()
            .filter(Grant::holder_type.eq(holder.kind.as_str()))
            .filter(Grant::holder_id.eq(holder.id))
            .filter(Grant::expires_at.gt(laravel::now().timestamp()))
            .when_some(valid_since, |query, since| query.filter(Grant::created_at.ge(since)))
    }

    /// Ends the grant before its time: its refresh tokens and its access token stop working at once, told as
    /// [`GrantRevoked`] in the same transaction. Returns whether this call ended it: `false` when it had ended already,
    /// such as by another request at the same moment.
    ///
    /// Tried up to three times when the database ends it for a conflict with another change at the same time, and only
    /// once inside a transaction of yours, which is yours to repeat. At each attempt the listeners that act in the
    /// transaction run again, see [`events`](crate::events).
    ///
    /// # Errors
    ///
    /// When it can't be deleted, or a listener of the event in the transaction fails.
    pub async fn revoke(self, reason: RevokedBecause) -> laravel::Result<bool> {
        Box::pin(db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
            // Its access token may have changed hands since the grant was loaded: the one it holds now is the one to
            // end.
            let Some(Held { grant: current, .. }) = Grant::hold(self.clone()).await? else {
                return Ok(false);
            };
            let client = Client::query().find(current.oauth_client_id).await?;
            let revoked = GrantRevoked {
                grant_id: current.id,
                client_id: client.as_ref().map_or_default(|client| client.client_id.clone()),
                client_name: client.map_or_default(|client| client.name),
                holder_type: current.holder_type.clone(),
                holder_id: current.holder_id,
                reason,
            };
            current.end_quietly().await?;
            revoked.dispatch().await?;

            Ok(true)
        }))
        .await
    }

    /// Locks the grant `seen` names in the one order every change of a grant takes: its access token first, as revoking
    /// a token locks it before the grant ends with it, then its refresh tokens, then its own row. A client's row comes
    /// after its grants, as when its holder is deleted. `None` when the grant ended meanwhile.
    ///
    /// A token revoked while this waited for it was replaced by a newer one or ended with its grant, so the grant is
    /// read again and its token locked, until the token is there or the grant reads as before (MySQL and MariaDB read
    /// what the transaction saw first). When the grant holds another token by the time its row is locked, that token
    /// isn't locked yet: [`Held::with_its_token`] says so.
    async fn hold(seen: Self) -> laravel::Result<Option<Held>> {
        let mut token = seen.api_token_id;
        while let Some(id) = token
            && ApiToken::query().lock_for_update().find(id).await?.is_none()
        {
            let again = Grant::query().find(seen.id).await?.and_then(|grant| grant.api_token_id);
            if again == token {
                break;
            }
            token = again;
        }
        RefreshToken::query()
            .filter(RefreshToken::oauth_grant_id.eq(seen.id))
            .order_by(RefreshToken::id)
            .lock_for_update()
            .get()
            .await?;
        let Some(grant) = Grant::query().lock_for_update().find(seen.id).await? else {
            return Ok(None);
        };
        let with_its_token = grant.api_token_id == token;

        Ok(Some(Held { grant, with_its_token }))
    }

    /// Locks `grants` as [`hold`](Self::hold) locks one, for a change of many at once: all their access tokens first,
    /// in the order of their keys as revoking a holder's tokens takes them, then their refresh tokens, then the grants.
    pub(crate) async fn hold_all(grants: &[Self]) -> laravel::Result<()> {
        if grants.is_empty() {
            return Ok(());
        }
        let tokens: Vec<i64> = grants.iter().filter_map(|grant| grant.api_token_id).collect();
        let ids: Vec<i64> = grants.iter().map(|grant| grant.id).collect();
        if !tokens.is_empty() {
            ApiToken::query()
                .filter(ApiToken::id.is_in(&tokens))
                .order_by(ApiToken::id)
                .lock_for_update()
                .get()
                .await?;
        }
        RefreshToken::query()
            .filter(RefreshToken::oauth_grant_id.is_in(&ids))
            .order_by(RefreshToken::id)
            .lock_for_update()
            .get()
            .await?;
        Grant::query()
            .filter(Grant::id.is_in(&ids))
            .order_by(Grant::id)
            .lock_for_update()
            .get()
            .await?;

        Ok(())
    }

    /// Whether `current`, the grants read again under their clients' rows, are among `seen`, the ones
    /// [`hold_all`](Self::hold_all) locked, each with the access token it had then. A grant ended meanwhile is no
    /// matter; one started meanwhile or holding a token replaced meanwhile is, as its token isn't locked yet.
    pub(crate) fn are_held(seen: &[Self], current: &[Self]) -> bool {
        current.iter().all(|grant| {
            seen.iter()
                .any(|held| held.id == grant.id && held.api_token_id == grant.api_token_id)
        })
    }

    /// Ends the grant, which expired, with its access token and without telling anyone. Returns whether this call ended
    /// it.
    async fn clear(self) -> laravel::Result<bool> {
        Box::pin(db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
            let Some(Held { grant, .. }) = Grant::hold(self.clone()).await? else {
                return Ok(false);
            };
            grant.end_quietly().await?;

            Ok(true)
        }))
        .await
    }

    /// Deletes the grant and revokes its access token, without telling anyone: for a grant that is replaced.
    async fn end_quietly(self) -> laravel::Result<()> {
        let token = self.api_token_id;
        self.delete().await?;

        revoke_token(token).await
    }
}

/// Revokes the API token stored under `id`, when there is one.
async fn revoke_token(id: Option<i64>) -> laravel::Result<()> {
    if let Some(id) = id
        && let Some(token) = ApiToken::query().find(id).await?
    {
        token.revoke().await?;
    }

    Ok(())
}

/// Deletes what can't be used any more, as `oauth:prune` does; returns how many rows went.
///
/// That is codes and refresh tokens past their end and grants an hour after theirs, and clients that described
/// themselves by a document without a grant, fetched longer ago than the provider keeps them: a day unless set, well
/// past a consent page left open and a code.
///
/// # Errors
///
/// When they can't be deleted.
pub async fn prune() -> laravel::Result<u64> {
    let keep_unused_clients_for = laravel::resolve::<Settings>().await?.keep_unused_clients_for;
    let before = laravel::now().minus(1.hours()).timestamp();
    // Found by their end, the rows are locked in another order than by whoever ends their grant or deletes their
    // holder.
    let codes = db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
        AuthorizationCode::query()
            .filter(AuthorizationCode::expires_at.lt(before))
            .delete()
            .await
    })
    .await?;
    let refresh_tokens = db::transaction_with_attempts(CONFLICT_ATTEMPTS, async |_| {
        RefreshToken::query()
            .filter(RefreshToken::expires_at.lt(before))
            .delete()
            .await
    })
    .await?;
    let mut grants = 0;
    for grant in Grant::query().filter(Grant::expires_at.lt(before)).get().await? {
        grants += u64::from(grant.clear().await?);
    }
    let documents = Client::query()
        .filter(
            Client::kind.eq(ClientKind::Document)
                & Client::fetched_at.lt(laravel::now().timestamp().checked_sub(keep_unused_clients_for)?)
                & Client::id.is_not_in(db::table("oauth_grants").select(["oauth_client_id"])),
        )
        .delete()
        .await?;

    Ok(codes + refresh_tokens + grants + documents)
}

/// Whether the `resource` a client asks for (RFC 8707) is `own`, as URLs: the scheme and host in any case, the default
/// port named or not, and the path with or without a slash at its end, as clients write it. One with a fragment or with
/// a user name or password is never it.
pub(crate) fn is_resource(asked: &str, own: &str) -> bool {
    fn compared(url: &Url) -> (&str, Option<&str>, Option<u16>, &str, Option<&str>) {
        let path = url.path().trim_end_matches('/');
        (
            url.scheme(),
            url.host_str(),
            url.port_or_known_default(),
            path,
            url.query(),
        )
    }

    if asked == own {
        return true;
    }
    // A URL parser drops control characters at the ends and tabs and line breaks inside, which a resource doesn't
    // hold.
    if asked
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return false;
    }
    match (Url::parse(asked), Url::parse(own)) {
        (Ok(asked), Ok(own)) => {
            asked.fragment().is_none()
                && asked.username().is_empty()
                && asked.password().is_none()
                && compared(&asked) == compared(&own)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_resource_is_compared_as_a_url() {
        let own = "https://app.example.com/mcp";
        for asked in [
            own,
            "https://app.example.com/mcp/",
            "HTTPS://App.Example.com/mcp",
            "https://app.example.com:443/mcp",
        ] {
            assert!(super::is_resource(asked, own), "{asked}");
        }
        for asked in [
            "http://app.example.com/mcp",
            "https://app.example.com:8443/mcp",
            "https://app.example.com/MCP",
            "https://app.example.com/mcp/tools",
            "https://app.example.com/mcp?x=1",
            "https://app.example.com/mcp#x",
            "https://someone@app.example.com/mcp",
            "https://someone:secret@app.example.com/mcp",
            "https://:secret@app.example.com/mcp",
            "https://evil.example.com/mcp",
            "app.example.com/mcp",
            "https://app.example.com/mcp\0",
            " https://app.example.com/mcp",
            "https://app.example.com/m\tcp",
        ] {
            assert!(!super::is_resource(asked, own), "{asked}");
        }
    }
}
