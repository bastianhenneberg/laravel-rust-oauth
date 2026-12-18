# The README's examples, compiled

The README shows its example as you would write it. Here it has what it needs around it to compile, in lines starting
with `#` that rustdoc hides: `cargo test --doc --all-features` compiles it, and `tests/readme.rs` checks that both
READMEs show the same code, the German one with its comments translated. The guide's examples, in `docs/guide.md`,
are compiled as part of the crate's documentation.

## Example 1 – Quick start

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
# use laravel_rust_oauth::OAuthServiceProvider;
# mod routes {
#     pub mod api {
#         pub fn routes(_route: &mut laravel::routing::Router) {}
#     }
# }
# fn main() {
# laravel::Application::configure().with_providers(|providers| {
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>()),
);
# }).with_routing(|routing, _| {

routing.web(|route| route.group(laravel_rust_oauth::routes));
// The endpoints for agents must sit at the root (RFC 8414), so the api group gets no prefix of its own,
// and every other API route names `/api` itself, as below.
routing
    .api(|route| {
        route.group(laravel_rust_oauth::client_routes);
        route.prefix("/api").group(routes::api::routes);
    })
    .api_prefix("");
# });
# }
```
