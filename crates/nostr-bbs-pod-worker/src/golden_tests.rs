//! Golden outputs for LEGACY pods (`profile/card`, WebID `…/profile/card#me`).
//!
//! The expected values in `tests/fixtures/legacy-webid-golden.json` were
//! captured from the behaviour of `origin/main` at 6a9c3629, before the
//! JSON-LD card work. A pod with no recorded layout must keep producing exactly
//! these bytes for ever: its WebID is referenced from other pods' ACLs, Solid
//! apps and DID documents.

use nostr_bbs_core::pod_layout::Layout;
use serde_json::{json, Value};

const BASE: &str = "https://forum.example";
const PK_A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const PK_B: &str = "abababababababababababababababababababababababababababababababab";

/// The key order `serde_json` serialises objects in, in THIS build.
///
/// `serde_json` sorts keys unless its `preserve_order` feature is on, and Cargo
/// unifies features across the packages of one build: the production worker
/// build (`-p nostr-bbs-pod-worker`, and wasm32) sorts; a workspace-wide test
/// run, or a run of several packages together, can switch `preserve_order` on
/// through another package. The Legacy card HTML and the DID document are
/// serialised with that order, so each configuration has its own golden. The
/// configuration is detected at run time, never assumed.
fn key_order() -> String {
    serde_json::to_string(&json!({"b": 1, "a": 2})).unwrap()
}

/// The six outputs, each as the exact text a pod would serve.
fn capture() -> Value {
    let mut out = serde_json::Map::new();
    for pk in [PK_A, PK_B] {
        out.insert(
            pk.to_string(),
            json!({
                "did_document": crate::build_did_nostr_document(pk, BASE, Layout::Legacy).to_string(),
                "webfinger": crate::remote_storage::webfinger_response(pk, "forum.example", BASE, Layout::Legacy).to_string(),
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
fn legacy_outputs_match_the_origin_main_capture_byte_for_byte() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/legacy-webid-golden.json"
    );
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let order = key_order();
    let expected = fixture
        .get(&order)
        .unwrap_or_else(|| panic!("no golden for key order {order}"));
    // `Value` equality on strings is byte equality: nothing is parsed or
    // re-serialised on either side.
    assert_eq!(&capture(), expected);
}

/// Both configurations have a golden, and they differ only where key order
/// matters, so neither can quietly stand in for the other.
#[test]
fn both_key_order_goldens_exist_and_differ_in_order_only() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/legacy-webid-golden.json"
    );
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let sorted = &fixture[r#"{"a":2,"b":1}"#];
    let kept = &fixture[r#"{"b":1,"a":2}"#];
    for pk in [PK_A, PK_B] {
        for key in ["webid_url", "webid_document_url"] {
            assert_eq!(sorted[pk][key], kept[pk][key], "{key} has no order");
        }
        for key in ["did_document", "webfinger"] {
            let (a, b) = (
                sorted[pk][key].as_str().unwrap(),
                kept[pk][key].as_str().unwrap(),
            );
            assert_ne!(a, b, "{key}: the two orders are different bytes");
            let (a, b): (Value, Value) = (
                serde_json::from_str(a).unwrap(),
                serde_json::from_str(b).unwrap(),
            );
            assert_eq!(a, b, "{key}: and the same document");
        }
        for key in ["card_html_anonymous", "card_html_named"] {
            let (a, b) = (
                sorted[pk][key].as_str().unwrap(),
                kept[pk][key].as_str().unwrap(),
            );
            assert_ne!(a, b);
            assert_eq!(a.len(), b.len(), "{key}: same bytes, different order");
        }
    }
}

#[test]
fn a_json_ld_pod_is_named_by_its_card_jsonld_everywhere() {
    let did = crate::build_did_nostr_document(PK_A, BASE, Layout::JsonLd);
    let webid = format!("{BASE}/pods/{PK_A}/profile/card.jsonld#me");
    assert_eq!(did["alsoKnownAs"][0], webid);
    assert!(
        did.to_string().contains(&webid),
        "the SolidWebID service names the JSON-LD WebID"
    );
    assert!(
        !did.to_string().contains("/profile/card#me"),
        "no legacy WebID leaks into a JSON-LD pod's DID document"
    );
    let wf = crate::remote_storage::webfinger_response(PK_A, "forum.example", BASE, Layout::JsonLd);
    assert_eq!(
        wf["links"][2]["href"],
        format!("{BASE}/pods/{PK_A}/profile/card.jsonld")
    );
}

#[test]
fn the_two_layouts_differ_only_in_the_card_name() {
    let legacy = crate::build_did_nostr_document(PK_B, BASE, Layout::Legacy).to_string();
    let jsonld = crate::build_did_nostr_document(PK_B, BASE, Layout::JsonLd).to_string();
    assert_eq!(
        legacy.replace("/profile/card#me", "/profile/card.jsonld#me"),
        jsonld
    );
}
