//! Golden outputs for LEGACY pods (`profile/card`, WebID `…/profile/card#me`).
//!
//! The expected values in `tests/fixtures/legacy-webid-golden.json` were
//! captured from the behaviour of `origin/main` at 6a9c3629, before the
//! JSON-LD card work. A pod with no recorded layout must keep producing exactly
//! these bytes for ever: its WebID is referenced from other pods' ACLs, Solid
//! apps and DID documents.

use serde_json::{json, Value};

const BASE: &str = "https://forum.example";
const PK_A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const PK_B: &str = "abababababababababababababababababababababababababababababababab";

fn capture() -> Value {
    let mut out = serde_json::Map::new();
    for pk in [PK_A, PK_B] {
        out.insert(
            pk.to_string(),
            json!({
                "did_document": crate::build_did_nostr_document(pk, BASE),
                "webfinger": crate::remote_storage::webfinger_response(pk, "forum.example", BASE),
                "card_html_anonymous": crate::webid::generate_webid_html(pk, None, BASE),
                "card_html_named": crate::webid::generate_webid_html(pk, Some("Alice"), BASE),
                "webid_url": crate::webid::webid_url(BASE, pk),
                "webid_document_url": crate::webid::webid_document_url(BASE, pk),
            }),
        );
    }
    Value::Object(out)
}

#[test]
fn legacy_outputs_match_the_origin_main_capture() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/legacy-webid-golden.json"
    );
    let expected: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(capture(), expected);
}
