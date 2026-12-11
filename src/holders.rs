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

/// When the credentials of the holder stored as kind and key last changed; `None` for one that isn't found.
pub(crate) type ValidSince = fn(Holder) -> Boxed<'static, Option<Timestamp>>;

/// The functions that know the holders of clients acting on their own.
#[derive(Clone, Copy)]
pub(crate) struct Services {
    /// Issues for them.
    pub(crate) issue: Issuer,
    /// Finds one, to register a client acting for it.
    pub(crate) exists: Finder,
}

/// The functions that know the application's holder types.
#[derive(Clone, Copy)]
pub(crate) struct Holders {
    /// The person signed in to the request, who may consent.
    pub(crate) signed_in: for<'a> fn(&'a Request, &'a [Ability]) -> Boxed<'a, Option<Person>>,
    /// Issues for people, who consented in the browser.
    pub(crate) people: Issuer,
    /// When a person's credentials last changed.
    pub(crate) people_valid_since: ValidSince,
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
            people_valid_since: |holder| Box::pin(valid_since::<U>(holder)),
            services: None,
        }
    }

    pub(crate) fn with_services<S: HasApiTokens>(self) -> Self {
        Self {
            services: Some(Services {
                issue: |holder, issue| Box::pin(issue_for::<S>(holder, issue)),
                exists: |holder| Box::pin(exists::<S>(holder)),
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
    let Ok(key) = H::Key::try_from(holder.id) else {
        return Ok(false);
    };

    Ok(H::find_token_holder(&holder.kind, key)
        .await?
        .is_some_and(|found| found.holder_kind() == holder.kind))
}

async fn valid_since<H: HasApiTokens>(holder: Holder) -> laravel::Result<Option<Timestamp>> {
    let Ok(key) = H::Key::try_from(holder.id) else {
        return Ok(None);
    };
    match H::find_token_holder(&holder.kind, key).await? {
        Some(found) if Holder::of(&found)? == holder => found.tokens_valid_since().await,
        _ => Ok(None),
    }
}

async fn issue_for<H: HasApiTokens>(holder: Holder, issue: Issue) -> laravel::Result<Result<Issued, Refused>> {
    let Ok(key) = H::Key::try_from(holder.id) else {
        return Ok(Err(Refused::Holder));
    };
    let Some(found) = H::find_token_holder(&holder.kind, key).await? else {
        return Ok(Err(Refused::Holder));
    };
    if Holder::of(&found)? != holder || !found.may_use_tokens().await? {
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
