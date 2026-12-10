//! The forum's Stratum request tokens verify under Stratum's own verifier.
//!
//! Every token here is made by the production path the browser uses
//! (`stratum::authorization` → `sign_nip98_token` → the `Signer` trait) and
//! checked with `stratum_node_core::verify_request`, the function the Stratum
//! node runs, from the published crate pinned exactly in `Cargo.toml`.
#![cfg(not(target_arch = "wasm32"))]

use futures::executor::block_on;
use nostr_bbs_client_core::stratum::{
    admission::AdmissionRoute, authorization, StratumRequest, StratumUrl, WritePrecondition,
};
use nostr_bbs_config::stratum::StratumNode;
use nostr_bbs_core::keys::{Keypair, PublicKey, SecretKey};
use nostr_bbs_core::signer::PrfSigner;
use stratum_node_core::{
    verify_request, DidNostr, ExpectedRequest, PodPath, RequestPolicy, UnixTime, VerifiedRequest,
    VerifyRequestError,
};

/// A fixed signing time, so the tests do not depend on the clock.
const SIGNED_AT: u64 = 1_765_000_000;

fn signer() -> PrfSigner {
    let secret = SecretKey::from_bytes([0x5a; 32]).expect("valid secret key");
    let public: PublicKey = secret.public_key();
    PrfSigner::new(Keypair { secret, public })
}

fn node() -> StratumNode {
    StratumNode::new(
        "https://stratum.example",
        "did:nostr:79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .expect("valid node")
}

/// The URL of `path` in the signer's own pod, built the way production
/// builds every pod URL: `StratumUrl::for_path` over a `PodPath`.
fn own_pod(signer: &PrfSigner, path: &str) -> StratumUrl {
    use nostr_bbs_core::signer::Signer;
    let pod_path =
        PodPath::parse(&format!("/pods/{}/{path}", signer.public_key())).expect("valid pod path");
    StratumUrl::for_path(&node(), &pod_path)
}

fn sign(signer: &PrfSigner, url: &StratumUrl, request: &StratumRequest, nonce: &str) -> String {
    block_on(authorization(signer, url, request, SIGNED_AT, nonce)).expect("signing succeeds")
}

fn verify(
    header: &str,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
) -> Result<VerifiedRequest, VerifyRequestError> {
    verify_request(
        header,
        &ExpectedRequest::new(method, url, body),
        UnixTime::from_secs(SIGNED_AT),
        &RequestPolicy::new(),
    )
}

fn decoded_tags(header: &str) -> Vec<Vec<String>> {
    use base64::Engine;
    let b64 = header.strip_prefix("Nostr ").expect("Nostr scheme");
    let json = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .expect("standard padded base64");
    let event: serde_json::Value = serde_json::from_slice(&json).expect("event json");
    serde_json::from_value(event["tags"].clone()).expect("tags")
}

fn signer_did(signer: &PrfSigner) -> DidNostr {
    use nostr_bbs_core::signer::Signer;
    DidNostr::from_hex(signer.public_key()).expect("forum key is a valid did:nostr key")
}

#[test]
fn a_pod_get_verifies_without_a_payload_and_carries_a_nonce() {
    let s = signer();
    let url = own_pod(&s, "");
    let request = StratumRequest::Get {
        accept: "text/turtle".into(),
    };
    let header = sign(&s, &url, &request, "n-1");

    let ok = verify(&header, "GET", url.as_str(), None).expect("GET verifies");
    assert_eq!(ok.signer(), signer_did(&s));
    assert_eq!(ok.payload(), None);

    let tags = decoded_tags(&header);
    let names: Vec<&str> = tags.iter().map(|t| t[0].as_str()).collect();
    assert_eq!(names, ["u", "method", "nonce"], "{tags:?}");
}

#[test]
fn a_pod_put_verifies_with_its_body_as_payload() {
    let s = signer();
    let url = own_pod(&s, "notes/hello.txt");
    let body = b"hello, stratum".to_vec();
    let request = StratumRequest::Put {
        body: body.clone(),
        content_type: "text/plain".into(),
        precondition: WritePrecondition::CreateOnly,
    };
    let header = sign(&s, &url, &request, "n-2");

    let ok = verify(&header, "PUT", url.as_str(), Some(&body)).expect("PUT verifies");
    assert!(ok.payload().is_some());
    // The same header does not verify for a different body.
    assert!(matches!(
        verify(&header, "PUT", url.as_str(), Some(b"tampered")),
        Err(VerifyRequestError::PayloadMismatch)
    ));
}

#[test]
fn an_empty_put_still_signs_a_payload() {
    let s = signer();
    let url = own_pod(&s, "empty.txt");
    let request = StratumRequest::Put {
        body: Vec::new(),
        content_type: "text/plain".into(),
        precondition: WritePrecondition::Replace("\"v1\"".into()),
    };
    let header = sign(&s, &url, &request, "n-3");
    verify(&header, "PUT", url.as_str(), Some(b"")).expect("empty body verifies as a body");
    assert!(matches!(
        verify(&header, "PUT", url.as_str(), None),
        Err(VerifyRequestError::UnexpectedPayloadTag)
    ));
}

#[test]
fn an_admission_post_verifies_with_its_json_payload() {
    let s = signer();
    let url = AdmissionRoute::Redeem.url(&node());
    let body = br#"{"purpose":"stratum.admission.v1"}"#.to_vec();
    let request = StratumRequest::PostJson { body: body.clone() };
    let header = sign(&s, &url, &request, "n-4");
    verify(&header, "POST", url.as_str(), Some(&body)).expect("POST verifies");
}

#[test]
fn a_payload_signed_for_a_get_is_refused() {
    // The forum never does this (StratumRequest::Get has no body); this pins
    // that the verifier refuses it, so the type's guarantee is the one that
    // matters.
    let s = signer();
    let url = own_pod(&s, "");
    let as_put = StratumRequest::Put {
        body: b"x".to_vec(),
        content_type: "text/plain".into(),
        precondition: WritePrecondition::CreateOnly,
    };
    let header = block_on(nostr_bbs_client_core::auth::nip98::sign_nip98_token(
        &s,
        url.as_str(),
        "GET",
        as_put.body(),
        SIGNED_AT,
        "n-5",
    ))
    .map(|t| format!("Nostr {t}"))
    .expect("signing succeeds");
    assert!(matches!(
        verify(&header, "GET", url.as_str(), None),
        Err(VerifyRequestError::UnexpectedPayloadTag)
    ));
}

#[test]
fn a_trailing_slash_difference_is_a_url_mismatch() {
    let s = signer();
    let container = own_pod(&s, "notes/");
    let header = sign(&s, &container, &StratumRequest::Head, "n-6");
    let without_slash = container.as_str().trim_end_matches('/');
    assert!(matches!(
        verify(&header, "HEAD", without_slash, None),
        Err(VerifyRequestError::UrlMismatch)
    ));
    // And a different method is refused for the same URL.
    assert!(matches!(
        verify(&header, "GET", container.as_str(), None),
        Err(VerifyRequestError::MethodMismatch)
    ));
}

#[test]
fn two_identical_requests_in_one_second_are_distinct_events() {
    let s = signer();
    let url = own_pod(&s, "");
    let request = StratumRequest::Delete;
    let first = verify(
        &sign(&s, &url, &request, "n-7"),
        "DELETE",
        url.as_str(),
        None,
    )
    .expect("first verifies");
    let second = verify(
        &sign(&s, &url, &request, "n-8"),
        "DELETE",
        url.as_str(),
        None,
    )
    .expect("second verifies");
    assert_ne!(
        first.event_id(),
        second.event_id(),
        "the gate's replay cache would refuse the second"
    );
}

#[test]
fn tokens_outside_the_sixty_second_window_are_refused() {
    let s = signer();
    let url = own_pod(&s, "");
    let header = sign(&s, &url, &StratumRequest::Head, "n-9");
    let late = verify_request(
        &header,
        &ExpectedRequest::new("HEAD", url.as_str(), None),
        UnixTime::from_secs(SIGNED_AT + 61),
        &RequestPolicy::new(),
    );
    assert!(matches!(
        late,
        Err(VerifyRequestError::CreatedTooLongAgo { .. })
    ));
}

#[test]
fn every_pod_url_production_builds_is_a_gate_pod_path_and_a_whatwg_fixed_point() {
    let s = signer();
    for path in [
        "",
        "notes/",
        "notes/hello.txt",
        "a/b/c/",
        "Mixed-Case_v1.0~x",
        "profile/card.jsonld",
        ".hidden",
        "...",
        // Every character the pod grammar admits.
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~",
        "x.txt.acl",
    ] {
        let url = own_pod(&s, path);
        let target = url
            .as_str()
            .strip_prefix(node().origin())
            .expect("under the origin");
        let parsed = PodPath::parse(target)
            .unwrap_or_else(|e| panic!("{path:?} -> {target}: gate refuses: {e}"));
        assert_eq!(parsed.owner(), signer_did(&s));

        // The browser would send exactly this string.
        let whatwg = url::Url::parse(url.as_str()).expect("absolute URL");
        assert_eq!(whatwg.as_str(), url.as_str(), "{path:?}");
    }
    // The root ACL, which sits beside the pod.
    let root = PodPath::pod_root(&signer_did(&s));
    let acl = StratumUrl::for_path(&node(), &root.acl_path().expect("root acl"));
    assert_eq!(
        url::Url::parse(acl.as_str()).expect("url").as_str(),
        acl.as_str()
    );
}

#[test]
fn steward_issue_and_probe_requests_verify_with_their_bodies() {
    use nostr_bbs_client_core::stratum::steward::{
        issue_body, operation_id_for, probe_body, steward_url,
    };
    let s = signer();
    let url = steward_url(&node());
    assert_eq!(
        url.as_str(),
        "https://stratum.example/api/v1/steward/invitations"
    );
    let node_did =
        DidNostr::from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("valid");
    let member =
        DidNostr::from_hex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
            .expect("valid");
    let op = operation_id_for(&member, SIGNED_AT);
    for (nonce, body) in [
        ("st-1", issue_body(&node_did, &op, &member, None)),
        ("st-2", probe_body()),
    ] {
        let request = StratumRequest::PostJson { body: body.clone() };
        let header = sign(&s, &url, &request, nonce);
        let ok = verify(&header, "POST", url.as_str(), Some(&body)).expect("POST verifies");
        assert_eq!(ok.signer(), signer_did(&s));
        assert!(ok.payload().is_some());
    }
}

/// After a 429 the panel retries the same issue, same body and same
/// `operation_id`, and `signed_fetch` signs it again with a fresh nonce. The
/// gate counts steward events by event ID and sends the same event again to
/// its gate-wide resend window (Stratum FT75), so the retry must be a new
/// event even when it is signed in the same second.
#[test]
fn a_steward_retry_is_a_new_event_with_the_same_operation() {
    use nostr_bbs_client_core::stratum::steward::{issue_body, operation_id_for, steward_url};
    let s = signer();
    let url = steward_url(&node());
    let node_did =
        DidNostr::from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("valid");
    let member =
        DidNostr::from_hex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
            .expect("valid");
    let op = operation_id_for(&member, SIGNED_AT);
    let body = issue_body(&node_did, &op, &member, None);
    let request = StratumRequest::PostJson { body: body.clone() };
    let first = sign(&s, &url, &request, "1765000000000-1");
    let retry = sign(&s, &url, &request, "1765000000000-2");
    assert_ne!(first, retry, "the retry is never the same bytes");
    let first = verify(&first, "POST", url.as_str(), Some(&body)).expect("verifies");
    let retry = verify(&retry, "POST", url.as_str(), Some(&body)).expect("verifies");
    assert_ne!(first.event_id(), retry.event_id(), "a new event");
    assert_eq!(first.payload(), retry.payload(), "for the same body");
}
