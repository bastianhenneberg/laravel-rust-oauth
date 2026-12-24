//! The package's messages and the German translation it brings.

mod common;

use std::collections::BTreeSet;

use laravel::lang;
use laravel::testing::prelude::*;
use laravel::validation::InvalidInput;
use laravel_rust_oauth::{CLIENT_NAME_INVALID, Client};
use serde_json::{Map, Value};

/// A new message without a translation fails here, and so does the translation of one that is gone.
#[laravel::test]
fn every_message_is_translated_into_german() {
    let messages: BTreeSet<&str> = include_str!("../src/messages.rs")
        .split("pub const ")
        .skip(1)
        .map(|message| message.split('"').nth(1).expect("a message is one string"))
        .collect();
    let german: Map<String, Value> = serde_json::from_str(include_str!("../lang/de.json")).expect("valid JSON");

    assert!(messages.contains(CLIENT_NAME_INVALID), "the messages were found");
    assert_eq!(german.keys().map(String::as_str).collect::<BTreeSet<_>>(), messages);
}

#[laravel::test(app = common::create)]
async fn a_refusal_is_told_in_the_current_language(_app: Application) -> laravel::Result<()> {
    for (language, message) in [
        ("en", CLIENT_NAME_INVALID),
        ("de", "Wähle einen Namen mit höchstens 100 sichtbaren Zeichen."),
    ] {
        lang::set_locale(language);
        let refused = Client::public("", ["https://agent.test/callback"]).await;
        let refused = refused.map(|_| ()).expect_err("it is refused");
        assert_eq!(
            refused.downcast_ref::<InvalidInput>(),
            Some(&InvalidInput::new().with("name", message)),
            "{language}"
        );
    }

    Ok(())
}
