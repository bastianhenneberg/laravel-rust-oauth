// A document client that proves itself with assertions it signs (`private_key_jwt`, RFC 7523): its keys come from the
// `jwks_uri` of its document, each assertion holds for this server alone, for a short time and once.
mod common;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{REDIRECT_URI, RESOURCE, User, VERIFIER, challenge, parameter, token};
use laravel::http::client;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use num_bigint::BigUint;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CLIENT_ID: &str = "https://agent.example.com/oauth/client.json";
const JWKS_URI: &str = "https://agent.example.com/oauth/jwks.json";
const ISSUER: &str = "http://localhost";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// A 2048-bit RSA key made for these tests alone, the same each time, so signers of either RSA algorithm share it.
const RSA_KEY: &[u8] = include_bytes!("keys/rsa-2048-test-only.pk8");

/// The two 512-bit primes of a 1024-bit RSA key made for these tests alone.
const SMALL_RSA_PRIMES: [&str; 2] = [
    "f9ebaea8c376a9b3241f94b02dd3ff2c67d9c144cba5c5eb06cefc31beb4c09e\
     08b949fd991ba8d3b2f1c29b29d110c969871fdb93a8c7ac62375064ff64d227",
    "de175e14a9cd27860b48aa3af3468856c4a49e01e74dee35eb4c4e65ffd1e9f6\
     1a31c1437b951b843f697c2489edbe4835ab1ca0609e56f774f4d3aa541d96ed",
];
/// What PKCS #1 v1.5 puts before a SHA-256 digest it signs (RFC 8017 §9.2).
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

/// A key the client signs with, and its public half as a JSON Web Key.
enum Signer {
    Rsa(RsaKeyPair, &'static str),
    /// An RSA key below 2048 bits, signing RS256 by hand, as aws-lc-rs signs with 2048 bits or more.
    SmallRsa {
        n: BigUint,
        d: BigUint,
    },
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

impl Signer {
    fn ec() -> Self {
        Self::Ec(EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
    }

    fn rsa(alg: &'static str) -> Self {
        Self::Rsa(RsaKeyPair::from_pkcs8(RSA_KEY).unwrap(), alg)
    }

    /// An RSA key of its own, not the one the other RSA signers share.
    fn other_rsa(alg: &'static str) -> Self {
        Self::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap(), alg)
    }

    /// The 1024-bit key, put together from its primes when a test asks for it.
    fn small_rsa() -> Self {
        let [p, q] = SMALL_RSA_PRIMES.map(|prime| BigUint::parse_bytes(prime.as_bytes(), 16).unwrap());
        let one = BigUint::from(1_u32);
        let d = BigUint::from(65_537_u32).modinv(&((&p - &one) * (&q - &one))).unwrap();
        Self::SmallRsa { n: p * q, d }
    }

    fn ed() -> Self {
        Self::Ed(Ed25519KeyPair::generate().unwrap())
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::Rsa(_, alg) => alg,
            Self::SmallRsa { .. } => "RS256",
            Self::Ec(_) => "ES256",
            Self::Ed(_) => "EdDSA",
        }
    }

    fn jwk(&self, kid: &str) -> Value {
        let encoded = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        match self {
            Self::Rsa(key, _) => {
                let public = RsaPublicKeyComponents::<Vec<u8>>::from(key.public_key());
                json!({ "kty": "RSA", "kid": kid, "use": "sig", "n": encoded(&public.n), "e": encoded(&public.e) })
            }
            Self::SmallRsa { n, .. } => {
                json!({ "kty": "RSA", "kid": kid, "use": "sig", "n": encoded(&n.to_bytes_be()), "e": encoded(&[1, 0, 1]) })
            }
            Self::Ec(key) => {
                let point = key.public_key().as_ref();
                json!({ "kty": "EC", "kid": kid, "crv": "P-256", "x": encoded(&point[1..33]), "y": encoded(&point[33..]) })
            }
            Self::Ed(key) => {
                json!({ "kty": "OKP", "kid": kid, "crv": "Ed25519", "x": encoded(key.public_key().as_ref()) })
            }
        }
    }

    /// The compact JWS of `claims` with `header`, signed.
    fn sign(&self, header: &Value, claims: &Value) -> String {
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let random = SystemRandom::new();
        let signature = match self {
            Self::Rsa(key, alg) => {
                let padding: &dyn signature::RsaEncoding = if *alg == "PS256" {
                    &signature::RSA_PSS_SHA256
                } else {
                    &signature::RSA_PKCS1_SHA256
                };
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(padding, &random, signed.as_bytes(), &mut signature).unwrap();
                signature
            }
            Self::SmallRsa { n, d } => {
                let length = n.to_bytes_be().len();
                let digest = Sha256::digest(signed.as_bytes());
                let mut encoded = vec![0xff; length];
                encoded[..2].copy_from_slice(&[0x00, 0x01]);
                let info = length - SHA256_DIGEST_INFO.len() - digest.len();
                encoded[info - 1] = 0x00;
                encoded[info..info + SHA256_DIGEST_INFO.len()].copy_from_slice(&SHA256_DIGEST_INFO);
                encoded[length - digest.len()..].copy_from_slice(&digest);
                let signature = BigUint::from_bytes_be(&encoded).modpow(d, n).to_bytes_be();
                [vec![0; length - signature.len()], signature].concat()
            }
            Self::Ec(key) => key.sign(&random, signed.as_bytes()).unwrap().as_ref().to_vec(),
            Self::Ed(key) => key.sign(signed.as_bytes()).as_ref().to_vec(),
        };
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// An assertion as the client makes it for this server, with `kid`, changed by `changed`.
    fn assertion(&self, kid: &str, changed: impl FnOnce(&mut Value)) -> String {
        let mut claims = claims();
        changed(&mut claims);
        self.sign(&json!({ "alg": self.alg(), "kid": kid, "typ": "JWT" }), &claims)
    }

    /// An assertion as the client makes it for this server, naming no key.
    fn unnamed_assertion(&self) -> String {
        self.sign(&json!({ "alg": self.alg() }), &claims())
    }
}

/// The claims of an assertion for this server, made now.
fn claims() -> Value {
    let now = laravel::now().timestamp().as_second();
    json!({
        "iss": CLIENT_ID,
        "sub": CLIENT_ID,
        "aud": ISSUER,
        "exp": now + 60,
        "iat": now,
        "jti": laravel::str::random(24),
    })
}

/// The form fields that authenticate with `assertion`.
fn signed(assertion: &str) -> [(&'static str, &str); 2] {
    [
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion),
    ]
}

fn document(offered: &Value) -> Value {
    json!({
        "client_id": CLIENT_ID,
        "client_name": "Signing Agent",
        "redirect_uris": ["http://localhost/callback"],
        "token_endpoint_auth_methods_supported": offered,
        "jwks_uri": JWKS_URI,
    })
}

fn key_set(keys: &[Value]) -> client::FakeResponse {
    client::response()
        .header("content-type", "application/jwk-set+json")
        .header("cache-control", "max-age=600")
        .body(json!({ "keys": keys }).to_string())
}

/// Lets Ada consent to the agent; the code the browser brings back. The agent is known from here on.
async fn code(app: &Application) -> laravel::Result<String> {
    let ada = User::named("Ada").await?;
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_challenge", &challenge(VERIFIER))
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "notes")
        .append_pair("resource", RESOURCE)
        .finish();
    let page = app
        .get(format!("/oauth/authorize?{query}"))
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    page.assert_ok();
    let answer = app
        .post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await;
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();

    Ok(parameter(&location, "code").unwrap_or_default())
}

/// Revokes nothing, as the agent authenticated by `credentials`: `200` when they hold.
async fn revoke(app: &Application, credentials: &[(&str, &str)]) -> TestResponse {
    app.post("/oauth/revoke")
        .form([&[("token", "nothing")][..], credentials].concat())
        .await
}

fn refused(answer: &TestResponse) {
    answer.assert_status(401);
    assert_eq!(answer.json()["error"], "invalid_client");
}

/// `assertion` with one bit of its signature changed.
fn with_changed_signature(assertion: &str) -> String {
    let (signed, signature) = assertion.rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    signature[0] ^= 1;
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// `assertion` with claims that hold as well as its own, but aren't the ones it signed.
fn with_other_claims(assertion: &str) -> String {
    let other = URL_SAFE_NO_PAD.encode(claims().to_string());
    let mut parts: Vec<&str> = assertion.split('.').collect();
    parts[1] = &other;
    parts.join(".")
}

#[laravel::test(app = common::create)]
async fn an_agent_that_only_signs_gets_and_refreshes_tokens_with_each_assertion_once(
    app: Application,
) -> laravel::Result<()> {
    let key = Signer::ec();
    let http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with("agent.example.com/oauth/jwks.json", key_set(&[key.jwk("k1")]));
    let code = code(&app).await?;
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", VERIFIER),
        ("client_id", CLIENT_ID),
        ("resource", RESOURCE),
    ];

    // It offers nothing but signed assertions, so its client_id alone isn't enough.
    refused(&token(&app, &exchange).await);
    let assertion = key.assertion("k1", |_| {});
    let signed = [
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion.as_str()),
    ];
    let tokens = token(&app, &[&exchange[..], &signed].concat()).await;
    tokens.assert_ok();
    let refresh_token = tokens.json()["refresh_token"].as_str().unwrap_or_default().to_owned();
    let refresh = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.as_str()),
    ];

    refused(&token(&app, &[&refresh[..], &signed].concat()).await);
    refused(&token(&app, &[&refresh[..], &[("client_id", CLIENT_ID)]].concat()).await);
    let again = key.assertion("k1", |_| {});
    token(
        &app,
        &[
            &refresh[..],
            &[
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", again.as_str()),
            ],
        ]
        .concat(),
    )
    .await
    .assert_ok();
    // The key set was fetched once and kept.
    assert_eq!(http.sent().iter().filter(|sent| sent.url() == JWKS_URI).count(), 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_assertion_that_doesnt_hold_is_refused(app: Application) -> laravel::Result<()> {
    let key = Signer::ec();
    let other = Signer::ec();
    let _http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with("agent.example.com/oauth/jwks.json", key_set(&[key.jwk("k1")]));
    code(&app).await?;
    let now = laravel::now().timestamp().as_second();
    let part = |json: Value| URL_SAFE_NO_PAD.encode(json.to_string());
    let claims = json!({ "iss": CLIENT_ID, "sub": CLIENT_ID, "aud": ISSUER, "exp": now + 60, "jti": "unsigned" });

    for assertion in [
        // Made for the token endpoint, as RFC 7523 once allowed: rfc7523bis takes the issuer alone.
        key.assertion("k1", |claims| claims["aud"] = json!(format!("{ISSUER}/oauth/token"))),
        key.assertion("k1", |claims| claims["aud"] = json!("https://other.example.com")),
        key.assertion("k1", |claims| {
            claims["aud"] = json!([ISSUER, "https://other.example.com"]);
        }),
        key.assertion("k1", |claims| {
            claims["iss"] = json!("https://other.example.com/client.json");
        }),
        key.assertion("k1", |claims| claims["sub"] = json!("someone")),
        key.assertion("k1", |claims| claims["exp"] = json!(now - 120)),
        key.assertion("k1", |claims| claims["exp"] = json!(now + 3600)),
        key.assertion("k1", |claims| claims["exp"] = json!(i64::MAX)),
        key.assertion("k1", |claims| claims["exp"] = Value::Null),
        key.assertion("k1", |claims| claims["jti"] = Value::Null),
        // Signed by a key that isn't the client's, under the name of its own.
        other.assertion("k1", |_| {}),
        format!("{}.{}.", part(json!({ "alg": "none" })), part(claims.clone())),
        format!(
            "{}.{}.c2ln",
            part(json!({ "alg": "HS256", "kid": "k1" })),
            part(claims.clone())
        ),
        key.sign(&json!({ "alg": "ES256", "kid": "k1", "crit": ["exp"] }), &claims),
        // Signed by the client, but as another kind of token, such as an access token.
        key.sign(&json!({ "alg": "ES256", "kid": "k1", "typ": "at+jwt" }), &claims),
        "not.a.jwt".to_owned(),
    ] {
        let signed = [
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
        ];
        refused(&revoke(&app, &signed).await);
    }
    let assertion = key.assertion("k1", |_| {});
    for credentials in [
        &[
            ("client_assertion_type", "urn:example:other"),
            ("client_assertion", assertion.as_str()),
        ][..],
        &[("client_assertion", assertion.as_str())],
        &[("client_assertion_type", ASSERTION_TYPE)],
        &[
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
            ("client_id", "https://other.example.com/client.json"),
        ],
        &[
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
            ("client_secret", "shared"),
        ],
    ] {
        refused(&revoke(&app, credentials).await);
    }
    revoke(
        &app,
        &[
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
        ],
    )
    .await
    .assert_ok();

    Ok(())
}

// Each algorithm verifies the client's own signature over what it signed, and nothing else: not another key's under
// the name of the client's, not a changed signature, not other claims, and not a header naming another algorithm.
#[laravel::test(app = common::create)]
async fn every_algorithm_verifies_only_the_clients_signature_over_what_it_signed(
    app: Application,
) -> laravel::Result<()> {
    let ec = Signer::ec();
    let ed = Signer::ed();
    let _http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with(
            "agent.example.com/oauth/jwks.json",
            key_set(&[Signer::rsa("RS256").jwk("rsa"), ec.jwk("ec"), ed.jwk("ed")]),
        );
    code(&app).await?;

    for (key, kid, other, another_algorithm) in [
        (Signer::rsa("RS256"), "rsa", Signer::other_rsa("RS256"), "PS256"),
        (Signer::rsa("PS256"), "rsa", Signer::other_rsa("PS256"), "RS256"),
        (ec, "ec", Signer::ec(), "EdDSA"),
        (ed, "ed", Signer::ed(), "ES256"),
    ] {
        let alg = key.alg();
        let mut claims = claims();
        claims["jti"] = json!(format!("{alg} under another algorithm"));
        for assertion in [
            other.assertion(kid, |_| {}),
            with_changed_signature(&key.assertion(kid, |_| {})),
            with_other_claims(&key.assertion(kid, |_| {})),
            key.sign(&json!({ "alg": another_algorithm, "kid": kid }), &claims),
        ] {
            let answer = revoke(&app, &signed(&assertion)).await;
            assert_eq!(answer.status(), 401, "{alg}: {assertion}");
            refused(&answer);
        }
        revoke(&app, &signed(&key.assertion(kid, |_| {}))).await.assert_ok();
    }

    Ok(())
}

// An RSA key below 2048 bits is too weak to prove a client (RFC 7518 §3.3), however good its signature.
#[laravel::test(app = common::create)]
async fn a_signature_by_an_rsa_key_under_2048_bits_is_refused(app: Application) -> laravel::Result<()> {
    let small = Signer::small_rsa();
    let _http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with("agent.example.com/oauth/jwks.json", key_set(&[small.jwk("small")]));
    code(&app).await?;

    refused(&revoke(&app, &signed(&small.assertion("small", |_| {}))).await);

    Ok(())
}

// The audience is APP_URL's issuer, whatever host the client's request names.
#[laravel::test(app = common::create)]
async fn an_assertion_names_app_urls_issuer_under_any_host(app: Application) -> laravel::Result<()> {
    let key = Signer::ec();
    let _http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with("agent.example.com/oauth/jwks.json", key_set(&[key.jwk("k1")]));
    code(&app).await?;
    let revoke_at = |assertion: String| {
        app.post("/oauth/revoke").header("host", "tenant.localhost").form([
            ("token", "nothing".to_owned()),
            ("client_assertion_type", ASSERTION_TYPE.to_owned()),
            ("client_assertion", assertion),
        ])
    };

    refused(
        &revoke_at(key.assertion("k1", |claims| {
            claims["aud"] = json!("http://tenant.localhost");
        }))
        .await,
    );
    revoke_at(key.assertion("k1", |_| {})).await.assert_ok();

    Ok(())
}

fn with_tenants() -> Application {
    common::configure(common::provider().trust_hosts(["*.tenants.localhost"])).create()
}

// Under a host the application trusts, the audience is that host's issuer, and no other.
#[laravel::test(app = with_tenants)]
async fn at_a_trusted_host_an_assertion_names_that_hosts_issuer(app: Application) -> laravel::Result<()> {
    let key = Signer::ec();
    let _http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with("agent.example.com/oauth/jwks.json", key_set(&[key.jwk("k1")]));
    code(&app).await?;
    let revoke_at = |host: &'static str, assertion: String| {
        app.post("/oauth/revoke").header("host", host).form([
            ("token", "nothing".to_owned()),
            ("client_assertion_type", ASSERTION_TYPE.to_owned()),
            ("client_assertion", assertion),
        ])
    };
    let for_audience = |audience: &'static str| {
        key.assertion("k1", |claims| {
            claims["aud"] = json!(audience);
        })
    };

    refused(&revoke_at("a.tenants.localhost", key.assertion("k1", |_| {})).await);
    refused(&revoke_at("a.tenants.localhost", for_audience("http://b.tenants.localhost")).await);
    refused(&revoke_at("localhost", for_audience("http://a.tenants.localhost")).await);
    revoke_at("a.tenants.localhost", for_audience("http://a.tenants.localhost"))
        .await
        .assert_ok();

    Ok(())
}

// ChatGPT signs with RS256 and offers `none` as well: either holds, but an assertion it sends must.
#[laravel::test(app = common::create)]
async fn an_agent_that_offers_both_may_sign_with_rsa_ed25519_or_not_at_all(app: Application) -> laravel::Result<()> {
    let rsa = Signer::rsa("RS256");
    let pss = Signer::rsa("PS256");
    let ed = Signer::ed();
    let mut offered = document(&json!(["none", "private_key_jwt"]));
    offered["token_endpoint_auth_signing_alg"] = json!("RS256");
    let _http = client::fake()
        .with("agent.example.com/oauth/client.json", offered)
        .with(
            "agent.example.com/oauth/jwks.json",
            key_set(&[rsa.jwk("rsa"), ed.jwk("ed")]),
        );
    code(&app).await?;

    for assertion in [
        rsa.assertion("rsa", |_| {}),
        pss.assertion("rsa", |_| {}),
        ed.assertion("ed", |_| {}),
    ] {
        revoke(
            &app,
            &[
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", assertion.as_str()),
            ],
        )
        .await
        .assert_ok();
    }
    revoke(&app, &[("client_id", CLIENT_ID)]).await.assert_ok();
    let wrong = rsa.assertion("rsa", |claims| claims["jti"] = Value::Null);
    refused(
        &revoke(
            &app,
            &[
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", wrong.as_str()),
            ],
        )
        .await,
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_key_the_client_added_is_fetched_once_a_minute_passed_since_the_last_fetch(
    app: Application,
) -> laravel::Result<()> {
    let old = Signer::ec();
    let new = Signer::ec();
    let http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with(
            "agent.example.com/oauth/jwks.json",
            client::sequence()
                .push(key_set(&[old.jwk("old")]))
                .push(key_set(&[old.jwk("old"), new.jwk("new")]))
                .push(key_set(&[new.jwk("new")])),
        );
    code(&app).await?;
    let fetched = || http.sent().iter().filter(|sent| sent.url() == JWKS_URI).count();

    revoke(&app, &signed(&old.assertion("old", |_| {}))).await.assert_ok();
    refused(&revoke(&app, &signed(&new.assertion("new", |_| {}))).await);
    assert_eq!(fetched(), 1);
    app.travel(61.seconds());
    revoke(&app, &signed(&new.assertion("new", |_| {}))).await.assert_ok();
    revoke(&app, &signed(&old.assertion("old", |_| {}))).await.assert_ok();
    assert_eq!(fetched(), 2);
    refused(&revoke(&app, &signed(&Signer::ec().assertion("unknown", |_| {}))).await);
    assert_eq!(fetched(), 2);
    app.travel(61.seconds());
    refused(&revoke(&app, &signed(&Signer::ec().assertion("unknown", |_| {}))).await);
    assert_eq!(fetched(), 3);

    Ok(())
}

// A key set that is missing, isn't JSON or is too large is fetched no more often than one that works: once a minute,
// the first time included, so that a client can't make this server call its `jwks_uri` with every request.
#[laravel::test(app = common::create)]
async fn a_key_set_that_cant_be_used_is_fetched_at_most_once_a_minute(app: Application) -> laravel::Result<()> {
    let key = Signer::ec();
    let http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with(
            "agent.example.com/oauth/jwks.json",
            client::sequence()
                .push(client::response().status(404).body("gone"))
                .push(
                    client::response()
                        .header("content-type", "text/html")
                        .body(json!({ "keys": [key.jwk("k1")] }).to_string()),
                )
                .push(
                    client::response()
                        .header("content-type", "application/json")
                        .body(format!(r#"{{"keys":[],"x":"{}"}}"#, "a".repeat(70 * 1024))),
                )
                .push(key_set(&[key.jwk("k1")])),
        );
    code(&app).await?;
    let fetched = || http.sent().iter().filter(|sent| sent.url() == JWKS_URI).count();

    for times in 1..=3 {
        for _ in 0..3 {
            refused(&revoke(&app, &signed(&key.assertion("k1", |_| {}))).await);
        }
        assert_eq!(fetched(), times);
        app.travel(61.seconds());
    }
    revoke(&app, &signed(&key.assertion("k1", |_| {}))).await.assert_ok();
    assert_eq!(fetched(), 4);

    Ok(())
}

// Only a key for signatures, with the assertion's algorithm if it names one, verifies it; without a key ID, only the
// one key of its type, so that an assertion costs a single check of a signature.
#[laravel::test(app = common::create)]
async fn only_the_key_named_or_alone_for_signing_with_the_algorithm_verifies(app: Application) -> laravel::Result<()> {
    let rsa = Signer::rsa("RS256");
    let encrypting = Signer::ec();
    let first = Signer::ec();
    let second = Signer::ec();
    let mut rsa_key = rsa.jwk("rsa");
    rsa_key["alg"] = json!("RS256");
    let mut encryption_key = encrypting.jwk("enc");
    encryption_key["use"] = json!("enc");
    let _http = client::fake()
        .with(
            "agent.example.com/oauth/client.json",
            document(&json!(["private_key_jwt"])),
        )
        .with(
            "agent.example.com/oauth/jwks.json",
            key_set(&[rsa_key, encryption_key, first.jwk("first"), second.jwk("second")]),
        );
    code(&app).await?;

    for assertion in [
        Signer::rsa("PS256").assertion("rsa", |_| {}),
        encrypting.assertion("enc", |_| {}),
        first.unnamed_assertion(),
    ] {
        refused(&revoke(&app, &signed(&assertion)).await);
    }
    for assertion in [
        first.assertion("first", |_| {}),
        second.assertion("second", |_| {}),
        rsa.unnamed_assertion(),
    ] {
        revoke(&app, &signed(&assertion)).await.assert_ok();
    }

    Ok(())
}
