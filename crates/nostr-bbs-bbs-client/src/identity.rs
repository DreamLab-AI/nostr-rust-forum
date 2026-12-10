//! `did:nostr` identity + Solid pod / WebID URLs.
//!
//! Derived entirely from the kit's `nostr_bbs_core::did` (which delegates to the
//! canonical `solid_pod_rs` DID renderer) and `solid_pod_rs::webid`, so the BBS
//! surfaces the SAME identity + pod infrastructure as the main forum client —
//! no hand-rolled `did:`/pod URL formatting.

use nostr_bbs_core::{did_nostr_uri, is_valid_hex_pubkey, well_known_path, NostrPubkey};
use serde_json::Value;
use solid_pod_rs::webid::pod_git_clone_url;

/// A resolved viewer identity and its Solid pod surface.
///
/// The WebID is deliberately NOT part of it. A pod's WebID depends on the
/// layout recorded for that pod (`…/profile/card#me` for every pod created
/// before the JSON-LD card, `…/profile/card.jsonld#me` for newer ones), and
/// nothing here can know that: guessing from the pubkey alone would print the
/// wrong WebID for one of the two kinds. The pod's DID document carries the
/// recorded layout's WebID; use [`did_document_url`] and
/// [`webid_from_did_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// 64-char lowercase hex pubkey.
    pub pubkey_hex: String,
    /// `did:nostr:<hex>` URI.
    pub did: String,
    /// `git clone`-able pod-git URL.
    pub git_clone: String,
    /// Path at which the DID document is served.
    pub did_doc_path: String,
}

impl Identity {
    /// Derive identity + pod URLs from a hex pubkey and the pod API base.
    /// Returns `None` for a malformed pubkey (fail closed — no partial identity).
    pub fn derive(pubkey_hex: &str, pod_api: &str) -> Option<Identity> {
        if !is_valid_hex_pubkey(pubkey_hex) {
            return None;
        }
        let pk = NostrPubkey::from_hex(pubkey_hex).ok()?;
        let hex = pubkey_hex.to_ascii_lowercase();
        Some(Identity {
            did: did_nostr_uri(&pk),
            git_clone: pod_git_clone_url(pod_api, &hex),
            did_doc_path: well_known_path(&pk),
            pubkey_hex: hex,
        })
    }

    /// A short, BBS-friendly handle (`#abcd…wxyz`) for list rows.
    pub fn short(&self) -> String {
        let h = &self.pubkey_hex;
        if h.len() >= 12 {
            format!("#{}…{}", &h[..4], &h[h.len() - 4..])
        } else {
            format!("#{h}")
        }
    }
}

/// URL of the pod's DID document for `pubkey_hex`, the document that names the
/// WebID of the layout recorded for that pod.
pub fn did_document_url(pod_api: &str, pubkey_hex: &str) -> String {
    format!(
        "{}/.well-known/did/nostr/{}.json",
        pod_api.trim_end_matches('/'),
        pubkey_hex.to_ascii_lowercase()
    )
}

/// True when `webid` is an `http(s)` WebID of exactly this member's pod:
/// `…/pods/<hex>/profile/card#me` or `…/pods/<hex>/profile/card.jsonld#me`.
///
/// The host is not compared: the DID document came from the pod API itself, and
/// the pod worker names itself by the origin of the request (or its configured
/// public base), which need not spell the client's `pod_api` the same way.
/// What must match is the member and the card, so another member's WebID, a
/// different card name or a non-URL is refused.
pub fn is_webid_of_pod(webid: &str, pubkey_hex: &str) -> bool {
    let hex = pubkey_hex.to_ascii_lowercase();
    let Some(rest) = webid
        .strip_prefix("https://")
        .or_else(|| webid.strip_prefix("http://"))
    else {
        return false;
    };
    [
        format!("/pods/{hex}/profile/card#me"),
        format!("/pods/{hex}/profile/card.jsonld#me"),
    ]
    .iter()
    .any(|tail| {
        rest.strip_suffix(tail.as_str())
            .is_some_and(|host| !host.is_empty() && !host.contains(['#', '?', ' ']))
    })
}

/// The WebID a pod's DID document names (`alsoKnownAs`), if it is one of this
/// member's pod's two possible WebIDs ([`is_webid_of_pod`]). Anything else is
/// `None`: the client shows nothing rather than a WebID it cannot vouch for.
pub fn webid_from_did_document(doc: &Value, pubkey_hex: &str) -> Option<String> {
    doc.get("alsoKnownAs")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find(|w| is_webid_of_pod(w, pubkey_hex))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn derive_rejects_bad_pubkey() {
        assert!(Identity::derive("not-hex", "https://pods.example.com").is_none());
        assert!(Identity::derive("abc", "https://pods.example.com").is_none());
    }

    #[test]
    fn derive_produces_did_and_pod_urls() {
        let id = Identity::derive(PK, "https://pods.example.com").expect("valid");
        assert!(id.did.starts_with("did:nostr:"));
        assert!(id.did.contains(PK));
        assert!(id.git_clone.contains(PK));
    }

    #[test]
    fn short_handle_is_elided() {
        let id = Identity::derive(PK, "https://p").expect("valid");
        assert_eq!(id.short(), "#0000…0001");
    }

    fn doc_naming(webid: &str) -> Value {
        serde_json::json!({ "id": format!("did:nostr:{PK}"), "alsoKnownAs": [webid] })
    }

    #[test]
    fn the_webid_comes_from_the_did_document_of_each_layout() {
        let base = "https://pods.example.com";
        let legacy = format!("{base}/pods/{PK}/profile/card#me");
        let jsonld = format!("{base}/pods/{PK}/profile/card.jsonld#me");
        assert_eq!(
            webid_from_did_document(&doc_naming(&legacy), PK),
            Some(legacy)
        );
        assert_eq!(
            webid_from_did_document(&doc_naming(&jsonld), PK),
            Some(jsonld)
        );
    }

    #[test]
    fn the_pod_workers_own_spelling_of_its_base_is_accepted() {
        // The worker names itself by the request origin or its configured public
        // base, which need not equal the client's `pod_api` string.
        for webid in [
            format!("http://localhost:8787/pods/{PK}/profile/card.jsonld#me"),
            format!("https://pods.example.com/prefix/pods/{PK}/profile/card#me"),
        ] {
            assert_eq!(
                webid_from_did_document(&doc_naming(&webid), PK),
                Some(webid)
            );
        }
    }

    #[test]
    fn a_webid_that_is_not_this_pods_is_not_shown() {
        let base = "https://pods.example.com";
        for foreign in [
            format!("ftp://pods.example.com/pods/{PK}/profile/card#me"),
            format!("/pods/{PK}/profile/card#me"),
            format!("https://pods.example.com/x#/pods/{PK}/profile/card#me"),
            format!("{base}/pods/{PK}/profile/card"),
            format!("{base}/pods/{}/profile/card#me", "ab".repeat(32)),
            format!("{base}/pods/{PK}/profile/other#me"),
            "not a url".to_string(),
        ] {
            assert_eq!(
                webid_from_did_document(&doc_naming(&foreign), PK),
                None,
                "{foreign}"
            );
        }
        assert_eq!(webid_from_did_document(&serde_json::json!({}), PK), None);
    }

    #[test]
    fn the_did_document_url_is_the_workers_well_known_route() {
        assert_eq!(
            did_document_url("https://pods.example.com/", PK),
            format!("https://pods.example.com/.well-known/did/nostr/{PK}.json")
        );
    }

    /// The same DID document the pod worker renders, for both layouts, yields
    /// the matching WebID: client and worker agree end to end.
    #[test]
    fn the_workers_did_document_round_trips_to_the_webid() {
        use nostr_bbs_core::pod_layout::{webid_for, Layout};
        let base = "https://pods.example.com";
        let pk = NostrPubkey::from_hex(PK).unwrap();
        for layout in [Layout::Legacy, Layout::JsonLd] {
            let webid = webid_for(base, PK, layout);
            let doc = nostr_bbs_core::did::render_did_document_tier3(
                &pk,
                Some(&webid),
                &format!("{base}/pods/{PK}/"),
                None,
                None,
                None,
            );
            assert_eq!(webid_from_did_document(&doc, PK), Some(webid));
        }
    }
}
