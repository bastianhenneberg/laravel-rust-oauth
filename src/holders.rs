//! Whom tokens are issued for, without the application's holder types in every signature: the provider keeps
//! functions that know them.

use std::pin::Pin;

use laravel::auth::Authenticatable;
use laravel::prelude::*;
use laravel::time::Timestamp;
pub(crate) use laravel_rust_api_tokens::Holder;
use laravel_rust_api_tokens::{Ability, HasApiTokens, NewAccessToken};

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// The person signed in to the browser, who consents, with the scopes they may give.
#[derive(Debug, Clone)]
pub(crate) struct Person {
    pub(crate) holder: Holder,
    pub(crate) grantable: Vec<Ability>,
    /// When their credentials last changed, such as at a new password: what they gave before gives no token.
    pub(crate) tokens_valid_since: Option<Timestamp>,
}

/// An access token to issue: for which client, what, for which resource and how long.
#[derive(Debug, Clone)]
pub(crate) struct Issue {
    pub(crate) name: String,
    pub(crate) scopes: Vec<Ability>,
    pub(crate) resource: String,
    pub(crate) minutes: u32,
    /// When what the token rests on was given: the grant it refreshes, or the code it is exchanged for. A holder whose
    /// [`tokens_valid_since`](HasApiTokens::tokens_valid_since) is later, such as after a new password, gets none.
    pub(crate) given_at: Timestamp,
}

/// An access token issued, with the scopes it got: those asked for that its holder may still give.
#[derive(Debug)]
pub(crate) struct Issued {
    pub(crate) token: NewAccessToken,
    pub(crate) scopes: Vec<Ability>,
}

/// Why no token was issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The holder is gone or may not use tokens, such as when it was deactivated.
    Holder,
    /// The holder may give none of the scopes any more.
    Scopes,
    /// What the token would rest on was given before the holder's credentials last changed.
    Older,
}

/// Finds the holder stored as kind and key and issues a token for them, or says why not.
pub(crate) type Issuer = fn(Holder, Issue) -> Boxed<'static, Result<Issued, Refused>>;

/// Whether there is a holder stored as kind and key, of the type that knows it.
pub(crate) type Finder = fn(Holder) -> Boxed<'static, bool>;

/// Holds the holder stored as kind and key, its row locked until the transaction ends, and tells where it stands;
/// `None` for one that isn't found. Every transaction that issues for a holder takes this lock first, before any other,
/// as a new password takes the same row first: one of the two waits for the other.
pub(crate) type Hold = fn(Holder) -> Boxed<'static, Option<Standing>>;

/// Where a holder stands, read under its lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Standing {
    /// Whether its tokens may work.
    pub(crate) may_use_tokens: bool,
    /// When its credentials last changed, such as at a new password.
    pub(crate) tokens_valid_since: Option<Timestamp>,
}

impl Standing {
    /// Whether its credentials changed later than `read`, when a request read the holder. Later, not other: a
    /// holder in memory may keep the moment more precisely than the database.
    pub(crate) fn changed_after(&self, read: Option<Timestamp>) -> bool {
        match (self.tokens_valid_since, read) {
            (Some(now), Some(read)) => now > read,
            (now, _) => now.is_some(),
        }
    }
}

/// The functions that know the holders of clients acting on their own.
#[derive(Clone, Copy)]
pub(crate) struct Services {
    /// Issues for them.
    pub(crate) issue: Issuer,
    /// Finds one, to register a client acting for it.
    pub(crate) exists: Finder,
    /// Holds one, first in a token request of its client.
    pub(crate) hold: Hold,
}

/// The functions that know the application's holder types.
#[derive(Clone, Copy)]
pub(crate) struct Holders {
    /// The person signed in to the request, who may consent.
    pub(crate) signed_in: for<'a> fn(&'a Request, &'a [Ability]) -> Boxed<'a, Option<Person>>,
    /// Issues for people, who consented in the browser.
    pub(crate) people: Issuer,
    /// Holds a person, first in a transaction that issues for them.
    pub(crate) hold_person: Hold,
    /// The holders of clients acting on their own, when the application has any.
    pub(crate) services: Option<Services>,
}

impl std::fmt::Debug for Holders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Holders")
            .field("services", &self.services.is_some())
            .finish_non_exhaustive()
    }
}

impl Holders {
    pub(crate) fn of<U: HasApiTokens + Authenticatable>() -> Self {
        Self {
            signed_in: |request, scopes| Box::pin(signed_in::<U>(request, scopes)),
            people: |holder, issue| Box::pin(issue_for::<U>(holder, issue)),
            hold_person: |holder| Box::pin(hold::<U>(holder)),
            services: None,
        }
    }

    pub(crate) fn with_services<S: HasApiTokens>(self) -> Self {
        Self {
            services: Some(Services {
                issue: |holder, issue| Box::pin(issue_for::<S>(holder, issue)),
                exists: |holder| Box::pin(exists::<S>(holder)),
                hold: |holder| Box::pin(hold::<S>(holder)),
            }),
            ..self
        }
    }
}

/// The signed-in user of the request, with those of `scopes` they may give.
async fn signed_in<U: HasApiTokens + Authenticatable>(
    request: &Request,
    scopes: &[Ability],
) -> laravel::Result<Option<Person>> {
    let Some(user) = request.user::<U>().await? else {
        return Ok(None);
    };
    if !user.may_use_tokens().await? {
        return Ok(None);
    }

    Ok(Some(Person {
        holder: Holder::of(&user)?,
        grantable: grantable(&user, scopes).await?,
        tokens_valid_since: user.tokens_valid_since().await?,
    }))
}

/// Those of `scopes` `holder` may give, however much more its answer names.
async fn grantable<H: HasApiTokens>(holder: &H, scopes: &[Ability]) -> laravel::Result<Vec<Ability>> {
    let given = holder.grantable(scopes.to_vec()).await?;

    Ok(scopes.iter().copied().filter(|scope| given.contains(scope)).collect())
}

async fn exists<H: HasApiTokens>(holder: Holder) -> laravel::Result<bool> {
    Ok(holder.find::<H>().await?.is_some())
}

async fn hold<H: HasApiTokens>(holder: Holder) -> laravel::Result<Option<Standing>> {
    let Some(held) = holder.hold::<H>().await? else {
        return Ok(None);
    };

    Ok(Some(Standing {
        may_use_tokens: held.may_use_tokens().await?,
        tokens_valid_since: held.tokens_valid_since().await?,
    }))
}

/// Issues for `holder`. The transaction that calls it holds the holder already, with [`Hold`], so this plain read sees
/// the row as it is now, on MySQL and MariaDB too, whose snapshot starts only after that lock.
async fn issue_for<H: HasApiTokens>(holder: Holder, issue: Issue) -> laravel::Result<Result<Issued, Refused>> {
    let Some(found) = holder.find::<H>().await? else {
        return Ok(Err(Refused::Holder));
    };
    if !found.may_use_tokens().await? {
        return Ok(Err(Refused::Holder));
    }
    if found
        .tokens_valid_since()
        .await?
        .is_some_and(|since| issue.given_at < since)
    {
        return Ok(Err(Refused::Older));
    }
    let scopes = grantable(&found, &issue.scopes).await?;
    if scopes.is_empty() {
        return Ok(Err(Refused::Scopes));
    }

    let token = found
        .create_token(issue.name)
        .abilities(scopes.iter().copied())
        .for_resource(issue.resource)
        .expires_in_minutes(issue.minutes)
        .await?;

    Ok(Ok(Issued { token, scopes }))
}
