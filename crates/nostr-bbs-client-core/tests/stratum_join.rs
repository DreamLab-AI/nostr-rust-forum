//! A whole join, with every request the flow plans signed by the forum's
//! signer path and checked the way the Stratum node checks it.
//!
//! The "transport" here is a script of the node's answers; what is under test
//! is that each request the flow asks for would be accepted by
//! `stratum_node_core::verify_request` (the gate's and controller's
//! signed-request check) and, for the redemption, by
//! `AdmissionClaim::parse(..).check(..)` (the controller's claim check).
#![cfg(not(target_arch = "wasm32"))]

use futures::executor::block_on;
use nostr_bbs_client_core::stratum::admission::{check_notice, member_did, parse_invitation};
use nostr_bbs_client_core::stratum::join::{JoinFlow, Next, Step};
use nostr_bbs_client_core::stratum::reply::Reply;
use nostr_bbs_client_core::stratum::{authorization, StratumRequest};
use nostr_bbs_config::stratum::StratumNode;
use nostr_bbs_core::keys::{Keypair, SecretKey};
use nostr_bbs_core::signer::{PrfSigner, Signer};
use stratum_node_core::{
    admission_notice_v1_sha256, profile_acl, profile_card, verify_request, AdmissionClaim,
    ExpectedRequest, RequestPolicy, UnixTime, ADMISSION_NOTICE_V1,
};

const SIGNED_AT: u64 = 1_765_000_000;
const NODE_HEX: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const ORIGIN: &str = "https://stratum.example";
const INVITATION: &str = "00112233445566778899aabbccddeeff";
const OP: &str = "admission-00112233445566778899aabbccddeeff";

fn signer() -> PrfSigner {
    let secret = SecretKey::from_bytes([0x5a; 32]).expect("valid secret key");
    let public = secret.public_key();
    PrfSigner::new(Keypair { secret, public })
}

fn node() -> StratumNode {
    StratumNode::new(ORIGIN, &format!("did:nostr:{NODE_HEX}")).expect("valid node")
}

fn reply(status: u16, body: Vec<u8>, content_type: Option<&str>) -> Reply {
    Reply {
        status,
        body,
        content_type: content_type.map(str::to_owned),
        ..Reply::default()
    }
}

fn membership(me: &str, state: &str) -> Reply {
    let pod = if state == "reserved" {
        String::new()
    } else {
        format!("{ORIGIN}/pods/{me}/")
    };
    let body = serde_json::json!({
        "operation_id": OP, "did": format!("did:nostr:{me}"), "state": state, "pod_url": pod,
    });
    reply(200, body.to_string().into_bytes(), Some("application/json"))
}

/// The request fields the gate's preflight allows (Stratum review FT-1, L4):
/// six on pod paths, three on the admission and steward routes.
const POD_PREFLIGHT_FIELDS: [&str; 6] = [
    "Accept",
    "Authorization",
    "Content-Type",
    "If-Match",
    "If-None-Match",
    "Range",
];
const CONTROLLER_PREFLIGHT_FIELDS: [&str; 3] = ["Accept", "Authorization", "Content-Type"];

/// Every header the request sends to `url`, `Authorization` included, is
/// one the gate's preflight to that route allows.
fn assert_headers_pass_the_preflight(url: &str, request: &StratumRequest) {
    let path = &url[ORIGIN.len()..];
    let allowed: &[&str] = if path.starts_with("/api/v1/") {
        &CONTROLLER_PREFLIGHT_FIELDS
    } else {
        assert!(path.starts_with("/pods/"), "{path} is neither route");
        &POD_PREFLIGHT_FIELDS
    };
    let mut names: Vec<&str> = request.headers().iter().map(|(n, _)| *n).collect();
    names.push("Authorization");
    for name in names {
        assert!(
            allowed.contains(&name),
            "{name} to {path} would fail the preflight"
        );
    }
}

#[test]
fn every_request_of_a_join_is_one_the_node_accepts() {
    let s = signer();
    let me_hex = s.public_key().to_owned();
    let me = member_did(&me_hex).expect("the forum key is a valid did:nostr key");

    let notice_body = serde_json::json!({
        "node": format!("did:nostr:{NODE_HEX}"),
        "origin": ORIGIN,
        "notice": ADMISSION_NOTICE_V1,
        "notice_sha256": admission_notice_v1_sha256().to_hex(),
    });
    let notice = check_notice(notice_body.to_string().as_bytes(), &node()).expect("pinned");
    let invitation = parse_invitation(INVITATION).expect("valid");

    let (mut flow, mut next) = JoinFlow::begin(node(), me, notice.clone(), Some(invitation));

    // The node's answers, in order, for the steps the flow should take.
    let script: Vec<(Step, Reply)> = vec![
        (
            Step::Operation,
            reply(
                403,
                br#"{"error":{"code":"forbidden","message":"signer holds no membership"}}"#
                    .to_vec(),
                None,
            ),
        ),
        (Step::Redeem, membership(&me_hex, "reserved")),
        (Step::Operation, membership(&me_hex, "provisioned")),
        (Step::ReadCard, reply(404, Vec::new(), None)),
        (Step::WriteCard, reply(201, Vec::new(), None)),
        (Step::ReadAcl, reply(404, Vec::new(), None)),
        (Step::WriteAcl, reply(201, Vec::new(), None)),
        (Step::Confirm, membership(&me_hex, "active")),
    ];

    let mut nonce = 0;
    for (expected_step, answer) in script {
        let planned = match &next {
            Next::Send(p) | Next::SendAfter { planned: p, .. } => p.clone(),
            other => panic!("expected {expected_step:?}, got {other:?}"),
        };
        assert_eq!(planned.step, expected_step);
        assert!(planned.url.as_str().starts_with(ORIGIN));
        assert_headers_pass_the_preflight(planned.url.as_str(), &planned.request);

        nonce += 1;
        let header = block_on(authorization(
            &s,
            &planned.url,
            &planned.request,
            SIGNED_AT,
            &format!("join-{nonce}"),
        ))
        .expect("signing succeeds");
        let verified = verify_request(
            &header,
            &ExpectedRequest::new(
                planned.request.method(),
                planned.url.as_str(),
                planned.request.body(),
            ),
            UnixTime::from_secs(SIGNED_AT),
            &RequestPolicy::new(),
        )
        .unwrap_or_else(|e| panic!("{expected_step:?} refused by the node's verifier: {e}"));
        assert_eq!(verified.signer(), me);

        match (&planned.step, &planned.request) {
            (Step::Redeem, StratumRequest::PostJson { body }) => {
                let claim = AdmissionClaim::parse(body).expect("an admission claim");
                claim
                    .check(
                        &notice.node,
                        &verified.signer(),
                        &admission_notice_v1_sha256(),
                    )
                    .expect("the controller's claim check accepts it");
                assert_eq!(claim.invitation(), invitation);
            }
            (Step::WriteCard, StratumRequest::Put { body, .. }) => {
                assert_eq!(body, &profile_card(&me).into_bytes());
            }
            (Step::WriteAcl, StratumRequest::Put { body, .. }) => {
                assert_eq!(body, &profile_acl(&me).into_bytes());
            }
            (Step::Confirm, StratumRequest::PostJson { body }) => {
                let value: serde_json::Value = serde_json::from_slice(body).expect("json");
                assert_eq!(value["node"], format!("did:nostr:{NODE_HEX}"));
                assert_eq!(value["operation_id"], OP);
            }
            _ => {}
        }

        next = flow.on_reply(planned.step, Ok(answer));
    }
    assert_eq!(next, Next::Joined);
}
