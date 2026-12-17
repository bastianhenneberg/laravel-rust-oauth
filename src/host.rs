//! The hosts the server is an issuer under, besides the one in `APP_URL`.
//!
//! A request names its host itself, so a host only becomes part of an issuer once the application has said it is
//! one of its own: otherwise anyone who sends another `Host` would have the server describe itself, sign its answers
//! and check assertions as a server of that name.

use laravel::http::client::reqwest::Url;

/// The hosts besides the application's own under which the server is an issuer of its own, as
/// [`trust_hosts`](crate::OAuthServiceProvider::trust_hosts) sets them.
#[derive(Debug, Clone)]
pub(crate) enum TrustedHosts {
    /// These names, and `*.` and a name for its subdomains; none unless the application names them.
    Only(Vec<String>),
    /// Every host, for `*`: something before the server, such as the identification of a tenant, has turned every
    /// other host away.
    Any,
}

impl Default for TrustedHosts {
    fn default() -> Self {
        Self::Only(Vec::new())
    }
}

impl TrustedHosts {
    /// `hosts` as the framework's `trust_hosts` takes them: `*` trusts every host, the case doesn't count, and a port
    /// is left out.
    pub(crate) fn new(hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let hosts: Vec<String> = hosts.into_iter().map(Into::into).collect();
        if hosts.iter().any(|host| host == "*") {
            return Self::Any;
        }

        Self::Only(hosts.iter().map(|host| bare(without_port(host))).collect())
    }

    /// The issuer for a request to `requested`, a URL of the server as the request named it: `app_url` without a
    /// trailing slash, unless the request names another host the application trusts. Then the same scheme and that
    /// host, in lower case and without the dot that may end it, an IPv6 address in brackets, with the port the request
    /// named unless it is the scheme's own, so that each host has exactly one issuer.
    pub(crate) fn issuer(&self, app_url: &str, requested: &str) -> String {
        let own = app_url.trim_end_matches('/').to_owned();
        let (Ok(app), Ok(requested)) = (Url::parse(app_url), Url::parse(requested)) else {
            return own;
        };
        let Some(host) = requested.host_str().map(bare) else {
            return own;
        };
        if app.host_str().map(bare).is_none_or(|app_host| app_host == host) || !self.trusts(&host) {
            return own;
        }

        let scheme = app.scheme();
        let host = in_url(&host);
        match requested.port() {
            Some(port) if Some(port) != default_port(scheme) => format!("{scheme}://{host}:{port}"),
            _ => format!("{scheme}://{host}"),
        }
    }

    fn trusts(&self, host: &str) -> bool {
        match self {
            Self::Only(trusted) => trusted.iter().any(|trusted| covers(trusted, host)),
            Self::Any => true,
        }
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    }
}

/// `host` as it is compared: in lower case, an IPv6 address without its brackets, a name without the one dot that may
/// end it.
fn bare(host: &str) -> String {
    let host = host.trim_start_matches('[').trim_end_matches(']');

    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// `host` as a URL writes it: an IPv6 address in brackets.
fn in_url(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// `host` without the port after it, as in `tenant.example.com:8443` or `[::1]:8443`.
fn without_port(host: &str) -> &str {
    if host.starts_with('[') {
        let closing_bracket = host.find(']').map_or(host.len(), |at| at + 1);
        return &host[..closing_bracket];
    }
    match host.split_once(':') {
        Some((name, port)) if !port.contains(':') => name,
        _ => host,
    }
}

/// Whether `trusted`, a name or `*.` and a name for its subdomains, covers `host`.
fn covers(trusted: &str, host: &str) -> bool {
    match trusted.strip_prefix("*.") {
        Some(parent) => host
            .strip_suffix(parent)
            .is_some_and(|subdomain| subdomain.len() > 1 && subdomain.ends_with('.')),
        None => host == trusted,
    }
}

#[cfg(test)]
mod tests {
    use super::TrustedHosts;

    const APP_URL: &str = "https://app.example/";

    #[test]
    fn without_trusted_hosts_the_issuer_is_app_urls_whatever_host_a_request_names() {
        let none = TrustedHosts::default();

        for requested in [
            "https://app.example/",
            "https://tenant.example/",
            "http://elsewhere.example:8080/",
            "https://[::1]/",
        ] {
            assert_eq!(none.issuer(APP_URL, requested), "https://app.example", "{requested}");
        }
    }

    #[test]
    fn a_trusted_host_is_its_own_issuer_written_one_way() {
        let tenants = TrustedHosts::new(["*.tenants.example", "Shop.Example:8443"]);

        assert_eq!(
            tenants.issuer(APP_URL, "https://a.tenants.example/"),
            "https://a.tenants.example"
        );
        assert_eq!(
            tenants.issuer(APP_URL, "https://A.Tenants.Example./"),
            "https://a.tenants.example"
        );
        assert_eq!(
            tenants.issuer(APP_URL, "http://a.tenants.example/"),
            "https://a.tenants.example"
        );
        assert_eq!(
            tenants.issuer(APP_URL, "https://a.tenants.example:443/"),
            "https://a.tenants.example"
        );
        assert_eq!(
            tenants.issuer(APP_URL, "https://a.tenants.example:8443/"),
            "https://a.tenants.example:8443"
        );
        assert_eq!(tenants.issuer(APP_URL, "https://shop.example/"), "https://shop.example");
        assert_eq!(
            tenants.issuer(APP_URL, "http://a.tenants.example:443/"),
            "https://a.tenants.example",
            "the port of APP_URL's scheme, sent over another scheme, as behind a proxy that ends TLS"
        );
    }

    #[test]
    fn an_ipv6_address_is_trusted_with_or_without_brackets_and_its_issuer_has_them() {
        for trusted in ["::1", "[::1]", "[::1]:8443"] {
            let loopback = TrustedHosts::new([trusted]);

            assert_eq!(loopback.issuer(APP_URL, "https://[::1]/"), "https://[::1]", "{trusted}");
            assert_eq!(
                loopback.issuer(APP_URL, "https://[::1]:8443/"),
                "https://[::1]:8443",
                "{trusted}"
            );
        }
        assert_eq!(
            TrustedHosts::new(["[::2]"]).issuer(APP_URL, "https://[::1]/"),
            "https://app.example"
        );
    }

    #[test]
    fn a_host_the_application_doesnt_trust_gets_app_urls_issuer() {
        let tenants = TrustedHosts::new(["*.tenants.example"]);

        for requested in [
            "https://tenants.example/",
            "https://eviltenants.example/",
            "https://a.tenants.example.evil.example/",
            "https://.tenants.example/",
            "https://elsewhere.example/",
        ] {
            assert_eq!(tenants.issuer(APP_URL, requested), "https://app.example", "{requested}");
        }
    }

    #[test]
    fn the_application_s_own_host_keeps_app_url_as_it_is_written() {
        let every = TrustedHosts::new(["*"]);

        assert_eq!(
            every.issuer("http://localhost:8000", "http://LOCALHOST:8000/"),
            "http://localhost:8000"
        );
        assert_eq!(
            every.issuer("https://app.example/", "http://app.example./"),
            "https://app.example"
        );
        assert_eq!(
            every.issuer(APP_URL, "https://app.example:8443/"),
            "https://app.example",
            "APP_URL's host on another port"
        );
        assert_eq!(
            every.issuer(APP_URL, "https://anything.example/"),
            "https://anything.example"
        );
    }
}
