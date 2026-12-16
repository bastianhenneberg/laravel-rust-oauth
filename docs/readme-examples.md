# The README's examples, compiled

The README shows each example as you would write it. Here each one, under the README's section it stands in, has what it
needs around it to compile, in lines starting with `#` that rustdoc hides: `cargo test --doc --all-features` compiles
them, and `tests/readme.rs` checks that both READMEs show the same code as these, the German one with its comments
translated.

## Example 1 – the introduction

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
# use laravel_rust_oauth::OAuthServiceProvider;
# fn main() {
# laravel::Application::configure().with_providers(|providers| {
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(),
);
# }).with_routing(|routing, _| {

routing.api(|route| route.group(laravel_rust_oauth::client_routes)).api_prefix("");
routing.web(|route| route.group(laravel_rust_oauth::routes));
# });
# }
```

## Example 2 – Register the provider

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
# use laravel_rust_oauth::OAuthServiceProvider;
# fn main() {
# laravel::Application::configure().with_providers(|providers| {
providers.add(
    OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
        .scopes(laravel_rust_mcp_access::abilities::<Area>())
        .service_accounts::<ServiceAccount>(), // only if you have confidential clients
);
# });
# }
```

## Example 3 – Several hosts

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/mcp_access.rs"));
# use laravel_rust_oauth::OAuthServiceProvider;
# fn main() {
# let _ =
OAuthServiceProvider::new::<User>(laravel_rust_mcp_access::resource)
    .trust_hosts(["*.tenants.example.com", "shop.example.org"])
# ;
# }
```

## Example 4 – Mount the routes

```rust,no_run
# laravel::Application::configure().with_routing(|routing, _| {
routing.api(|route| route.group(laravel_rust_oauth::client_routes)).api_prefix("");
routing.web(|route| route.group(laravel_rust_oauth::routes));
# });
```

## Example 5 – What only your application knows

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/holders.rs"));
# use laravel_rust_oauth::Client;
# async fn register(account: ServiceAccount) -> laravel::Result<()> {
let new = Client::public("Inspector", ["http://localhost/oauth/callback"]).await?;
let service = Client::acting_for(&account, "Nightly import")?.await?; // service.secret, shown once
let theirs = Client::acting_for_holder(&account).await?; // check `client.is_acting_for(&account)` before changing one
# Ok(())
# }
# fn main() {}
```

## Example 6 – Switch it on

```rust,no_run
# async fn switch_off() -> laravel::Result<()> {
laravel::feature::deactivate(laravel_rust_oauth::authorization_server).await?;
# Ok(())
# }
```

## Example 7 – The pages

```rust,no_run
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_oauth::assert_ui_current("resources/js");
}
# fn main() {}
```

## Example 8 – Translations

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/localization.rs"));
# fn main() {
# laravel::Application::configure()
.with_localization_config(|localization| {
    for (name, english) in laravel_rust_oauth::MESSAGES {
        localization.add_validation_template(*name, *english);
    }
})
# ;
# }
```
