// laravel-rust-mcp-access depends on this crate, so the README's examples can't name it: these stand in for the two
// functions they use, with its signatures, and for an application's enum of areas.
pub mod laravel_rust_mcp_access {
    use laravel_rust_api_tokens::Ability;

    pub fn resource(issuer: &str) -> String {
        format!("{}/mcp", issuer.trim_end_matches('/'))
    }

    pub fn abilities<A>() -> impl Iterator<Item = Ability> {
        std::iter::empty()
    }
}

pub enum Area {}
