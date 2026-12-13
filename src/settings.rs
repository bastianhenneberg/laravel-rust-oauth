//! What the application chose on the provider, for the rest of the package.

use std::time::Duration;

use laravel_rust_api_tokens::Ability;

/// The provider's choices, registered as a service.
#[derive(Debug, Clone)]
pub(crate) struct Settings {
    /// The scopes a client may ask for: abilities of the API tokens, in the order the consent page shows them.
    pub(crate) scopes: Vec<Ability>,
    /// The one resource tokens are issued for, such as the MCP endpoint, asked for when it is needed: its URL comes
    /// from the application's configuration.
    pub(crate) resource: fn() -> String,
    pub(crate) access_token_minutes: u32,
    pub(crate) refresh_token_idle_days: u16,
    pub(crate) grant_days: u16,
    pub(crate) max_grants_per_holder: u64,
    pub(crate) client_requests_per_minute: u32,
    pub(crate) keep_unused_clients_for: Duration,
    pub(crate) prune_at: String,
}

impl Settings {
    pub(crate) fn new(resource: fn() -> String) -> Self {
        Self {
            scopes: Vec::new(),
            resource,
            access_token_minutes: 60,
            refresh_token_idle_days: 30,
            grant_days: 90,
            max_grants_per_holder: 20,
            client_requests_per_minute: 30,
            keep_unused_clients_for: Duration::from_hours(24),
            prune_at: "03:29".to_owned(),
        }
    }

    /// The declared scope named `name`.
    pub(crate) fn scope(&self, name: &str) -> Option<Ability> {
        self.scopes.iter().copied().find(|scope| scope.name() == name)
    }

    /// Whether the application's choices make sense, checked when it boots.
    pub(crate) fn check(&self) -> laravel::Result<()> {
        if self.scopes.is_empty() {
            return Err(laravel::Error::msg(
                "The authorization server needs at least one scope a client may ask for.",
            ));
        }
        if let Some(twice) = self
            .scopes
            .iter()
            .enumerate()
            .find(|(at, scope)| self.scopes[..*at].contains(scope))
        {
            return Err(laravel::Error::msg(format!(
                "The scope `{}` is declared twice.",
                twice.1.name()
            )));
        }
        if self.access_token_minutes == 0 || self.access_token_minutes > 24 * 60 {
            return Err(laravel::Error::msg(
                "An access token must work at least a minute and at most a day.",
            ));
        }
        if self.refresh_token_idle_days == 0 || self.refresh_token_idle_days > self.grant_days {
            return Err(laravel::Error::msg(format!(
                "A refresh token's {} days without use must be at least 1 and at most a grant's {} days.",
                self.refresh_token_idle_days, self.grant_days,
            )));
        }
        if self.max_grants_per_holder == 0 {
            return Err(laravel::Error::msg("A holder must be allowed at least one grant."));
        }
        if self.client_requests_per_minute == 0 {
            return Err(laravel::Error::msg(
                "The token and revocation endpoints must take at least one request a minute.",
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTES: Ability = Ability::new("notes", "Notes");

    fn settings() -> Settings {
        Settings {
            scopes: vec![NOTES],
            ..Settings::new(|| "https://example.com/mcp".to_owned())
        }
    }

    #[test]
    fn the_defaults_with_a_scope_pass_the_check() -> laravel::Result<()> {
        settings().check()
    }

    #[test]
    fn nonsense_stops_the_boot() {
        let without_scopes = Settings::new(String::new);
        let twice = Settings {
            scopes: vec![NOTES, Ability::new("notes", "Notizen")],
            ..settings()
        };
        let forever = Settings {
            access_token_minutes: 24 * 60 + 1,
            ..settings()
        };
        let idle_longer_than_the_grant = Settings {
            refresh_token_idle_days: 91,
            ..settings()
        };
        let no_grants = Settings {
            max_grants_per_holder: 0,
            ..settings()
        };
        let no_requests = Settings {
            client_requests_per_minute: 0,
            ..settings()
        };

        for settings in [
            without_scopes,
            twice,
            forever,
            idle_longer_than_the_grant,
            no_grants,
            no_requests,
        ] {
            assert!(settings.check().is_err(), "{settings:?}");
        }
    }
}
