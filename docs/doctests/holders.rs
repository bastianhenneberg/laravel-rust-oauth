// The application's people and service accounts that the README's examples share.
use laravel_rust_api_tokens::{Ability, HasApiTokens, USER};

#[laravel::model::model]
#[derive(laravel::auth::Authenticatable)]
pub struct User {
    pub id: i64,
    #[auth(username)]
    pub email: String,
    #[serde(skip)]
    pub password: laravel::hash::PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<laravel::auth::RememberToken>,
}

impl HasApiTokens for User {
    type Key = i64;

    async fn find_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != USER {
            return Ok(None);
        }
        User::query().find(id).await
    }

    fn token_holder_id(&self) -> i64 {
        self.id
    }

    fn may_use_tokens(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }

    fn may_grant(&self, _ability: &Ability) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }
}

#[laravel::model::model(table = "service_accounts")]
pub struct ServiceAccount {
    pub id: i64,
    pub name: String,
}

impl HasApiTokens for ServiceAccount {
    type Key = i64;

    async fn find_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != "service_account" {
            return Ok(None);
        }
        ServiceAccount::query().find(id).await
    }

    fn holder_kind(&self) -> &'static str {
        "service_account"
    }

    fn token_holder_id(&self) -> i64 {
        self.id
    }

    fn may_use_tokens(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }

    fn may_grant(&self, _ability: &Ability) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }
}
