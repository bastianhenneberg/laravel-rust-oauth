//! Scopes as OAuth writes them, a space-separated list (RFC 6749 §3.3), read into the abilities the application
//! declares, so that past the edge every check works with the type.

use laravel_rust_api_tokens::Ability;

use crate::settings::Settings;

/// The scopes `text` names, each once, in the order the application declares them; `None` when it names one the
/// application doesn't declare. Without `text`, none.
pub(crate) fn parse(text: Option<&str>, settings: &Settings) -> Option<Vec<Ability>> {
    let mut named = Vec::new();
    for name in text.unwrap_or_default().split(' ').filter(|name| !name.is_empty()) {
        named.push(settings.scope(name)?);
    }

    Some(declared_order(&named, settings))
}

/// `scopes` in the order the application declares them, each once.
pub(crate) fn declared_order(scopes: &[Ability], settings: &Settings) -> Vec<Ability> {
    settings
        .scopes
        .iter()
        .copied()
        .filter(|scope| scopes.contains(scope))
        .collect()
}

/// The scopes as OAuth writes them.
pub(crate) fn to_text(scopes: &[Ability]) -> String {
    scopes.iter().map(Ability::name).collect::<Vec<_>>().join(" ")
}

/// The names of the scopes, as a grant stores them.
pub(crate) fn names(scopes: &[Ability]) -> Vec<String> {
    scopes.iter().map(|scope| scope.name().to_owned()).collect()
}

/// The declared scopes among `names`; one no longer declared is left out.
pub(crate) fn from_names(names: &[String], settings: &Settings) -> Vec<Ability> {
    let declared: Vec<Ability> = names.iter().filter_map(|name| settings.scope(name)).collect();

    declared_order(&declared, settings)
}

#[cfg(test)]
mod tests {
    use laravel_rust_api_tokens::text;

    use super::*;

    const NOTES: Ability = Ability::new("notes", text!("Notes"));
    const ADMIN: Ability = Ability::new("admin", text!("Administration"));
    const WRITE: Ability = Ability::new("mcp:write", text!("Change things"));

    fn settings() -> Settings {
        Settings {
            scopes: vec![NOTES, ADMIN, WRITE],
            ..Settings::new(str::to_owned)
        }
    }

    #[test]
    fn scopes_are_read_in_the_declared_order_each_once() {
        let settings = settings();

        assert_eq!(
            parse(Some("mcp:write  notes notes"), &settings),
            Some(vec![NOTES, WRITE])
        );
        assert_eq!(parse(None, &settings), Some(vec![]));
        assert_eq!(parse(Some(""), &settings), Some(vec![]));
        assert_eq!(to_text(&[NOTES, WRITE]), "notes mcp:write");
    }

    #[test]
    fn an_undeclared_scope_is_refused() {
        assert_eq!(parse(Some("notes offline_access"), &settings()), None);
        assert_eq!(parse(Some("Notes"), &settings()), None);
        assert_eq!(parse(Some("notes\tadmin"), &settings()), None);
    }

    #[test]
    fn a_stored_scope_no_longer_declared_is_left_out() {
        let stored = vec!["admin".to_owned(), "gone".to_owned(), "notes".to_owned()];

        assert_eq!(from_names(&stored, &settings()), vec![NOTES, ADMIN]);
    }
}
