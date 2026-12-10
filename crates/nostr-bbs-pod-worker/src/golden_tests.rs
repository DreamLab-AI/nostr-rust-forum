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

/// Replace the JSON-LD data island in a card's HTML with its parsed value.
///
/// Whether `serde_json` keeps insertion order or sorts keys depends on the
/// feature set of the whole build (`preserve_order` is switched on by feature
/// unification when several packages are tested together), so the island's key
/// order is not a property of the card. Everything outside the island stays
/// byte-exact, and the island is compared as a value.
fn normalise_card(html: &str) -> Value {
    const OPEN: &str = "<script type=\"application/ld+json\">";
    const CLOSE: &str = "</script>";
    let start = html.find(OPEN).expect("card has a JSON-LD island") + OPEN.len();
    let end = start + html[start..].find(CLOSE).expect("island is closed");
    json!({
        "before": &html[..start],
        "island": serde_json::from_str::<Value>(&html[start..end]).expect("island is JSON"),
        "after": &html[end..],
    })
}

fn capture() -> Value {
    let mut out = serde_json::Map::new();
    for pk in [PK_A, PK_B] {
        out.insert(
            pk.to_string(),
            json!({
                "did_document": crate::build_did_nostr_document(pk, BASE, Layout::Legacy),
                "webfinger": crate::remote_storage::webfinger_response(pk, "forum.example", BASE, Layout::Legacy),
                "card_html_anonymous": normalise_card(&crate::webid::generate_webid_html(pk, None, BASE)),
                "card_html_named": normalise_card(&crate::webid::generate_webid_html(pk, Some("Alice"), BASE)),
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
    let mut expected: Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for pk in [PK_A, PK_B] {
        for key in ["card_html_anonymous", "card_html_named"] {
            let html = expected[pk][key].as_str().expect("fixture holds HTML");
            expected[pk][key] = normalise_card(html);
        }
    }
    assert_eq!(capture(), expected);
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
