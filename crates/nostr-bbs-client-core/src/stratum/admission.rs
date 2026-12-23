//! Joining a Stratum node: the notice, the claim, the membership operation.
//!
//! The wire types are `stratum-node-core`'s, so the forum and the node share
//! one definition of the claim bytes, the notice hash, identifiers and member
//! states. The checks follow the node's own clients (`stratum join` and its
//! front page) with one addition: the forum also pins the notice's `node` to
//! the configured `STRATUM_NODE`, because the forum is not served by the node.

use std::fmt;

use nostr_bbs_config::stratum::StratumNode;
use serde::Deserialize;
use stratum_node_core::{
    admission_notice_v1_sha256, AdmissionClaim, AdmissionFields, DidNostr, InvitationId,
    MemberState, OperationId, PodPath, Sha256Digest,
};

use super::reply::plain;
use super::StratumUrl;

/// The fragment key that carries an invitation: `#stratum-join=<id>`.
pub const JOIN_FRAGMENT_KEY: &str = "stratum-join";

/// One of the four admission routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionRoute {
    /// `GET /api/v1/admission/notice`, unsigned.
    Notice,
    /// `POST /api/v1/admission/redeem`.
    Redeem,
    /// `GET /api/v1/admission/operation`.
    Operation,
    /// `POST /api/v1/admission/confirm`.
    Confirm,
}

impl AdmissionRoute {
    /// The route's path.
    pub fn path(self) -> &'static str {
        match self {
            Self::Notice => "/api/v1/admission/notice",
            Self::Redeem => "/api/v1/admission/redeem",
            Self::Operation => "/api/v1/admission/operation",
            Self::Confirm => "/api/v1/admission/confirm",
        }
    }

    /// The route's URL on `node`.
    pub fn url(self, node: &StratumNode) -> StratumUrl {
        StratumUrl(format!("{}{}", node.origin(), self.path()))
    }
}

/// The member's identity as Stratum names it, from the signer's hex pubkey.
///
/// Returns `None` when the text is not 64 lowercase hex naming a valid key.
pub fn member_did(pubkey_hex: &str) -> Option<DidNostr> {
    if pubkey_hex.len() != 64 || pubkey_hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    DidNostr::from_hex(pubkey_hex).ok()
}

/// Why text is not an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvitationProblem;

impl fmt::Display for InvitationProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("An invitation is 32 characters: the digits 0 to 9 and the letters a to f.")
    }
}

impl std::error::Error for InvitationProblem {}

/// Reads an invitation as pasted: surrounding whitespace is ignored and the
/// rest must be the 32 lowercase hex digits the node's operator was given.
///
/// # Errors
///
/// [`InvitationProblem`] for anything else.
pub fn parse_invitation(text: &str) -> Result<InvitationId, InvitationProblem> {
    text.trim().parse().map_err(|_| InvitationProblem)
}

/// Finds `stratum-join=<id>` in a URL fragment (with or without its `#`),
/// among `&`-separated entries. Returns `None` when the key is absent or its
/// value is not an invitation.
pub fn invitation_from_fragment(fragment: &str) -> Option<InvitationId> {
    let fragment = fragment.strip_prefix('#').unwrap_or(fragment);
    fragment
        .split('&')
        .filter_map(|entry| entry.split_once('='))
        .find(|(key, _)| *key == JOIN_FRAGMENT_KEY)
        .and_then(|(_, value)| parse_invitation(value).ok())
}

/// The fragment with any `stratum-join` entry removed, so the address bar
/// stops showing the invitation. Returns the remaining fragment without `#`.
pub fn fragment_without_invitation(fragment: &str) -> String {
    let fragment = fragment.strip_prefix('#').unwrap_or(fragment);
    fragment
        .split('&')
        .filter(|entry| entry.split_once('=').map_or(*entry, |(key, _)| key) != JOIN_FRAGMENT_KEY)
        .filter(|entry| !entry.is_empty())
        .collect::<Vec<_>>()
        .join("&")
}

/// What to do with the address bar's fragment at page start: the invitation
/// to keep (if the `stratum-join` entry holds a valid one) and the fragment to
/// leave behind, without any `stratum-join` entry, valid or not. `None` for
/// the fragment means there was no `stratum-join` entry and the address need
/// not change.
pub fn split_join_fragment(fragment: &str) -> (Option<InvitationId>, Option<String>) {
    let bare = fragment.strip_prefix('#').unwrap_or(fragment);
    let present = bare
        .split('&')
        .any(|entry| entry.split_once('=').map_or(entry, |(key, _)| key) == JOIN_FRAGMENT_KEY);
    if !present {
        return (None, None);
    }
    (
        invitation_from_fragment(bare),
        Some(fragment_without_invitation(bare)),
    )
}

/// The node's admission notice, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The node's identity, which the claim names.
    pub node: DidNostr,
    /// The notice text the member accepts, verbatim.
    pub text: String,
    /// The SHA-256 of the text, which the claim carries.
    pub sha256: Sha256Digest,
}

/// Why the node's notice is not acted on. Nothing is signed after one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeProblem {
    /// The answer is not the notice object.
    Unreadable,
    /// The notice names a node other than the configured one.
    OtherNode,
    /// The notice names an origin other than the configured one.
    OtherOrigin,
    /// The text does not hash to the digest sent with it.
    HashMismatch,
    /// The text is not the admission notice this client knows.
    UnknownNotice,
}

impl fmt::Display for NoticeProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "The node's admission notice could not be read.",
            Self::OtherNode => {
                "The node identifies itself differently from this forum's configuration, so \
                 nothing was signed."
            }
            Self::OtherOrigin => {
                "The node reports a different address from this forum's configuration, so \
                 nothing was signed."
            }
            Self::HashMismatch => {
                "The node's admission notice does not match its own checksum, so nothing was \
                 signed."
            }
            Self::UnknownNotice => {
                "The node's admission notice is not one this forum knows, so nothing was signed."
            }
        })
    }
}

impl std::error::Error for NoticeProblem {}

#[derive(Deserialize)]
struct WireNotice {
    node: DidNostr,
    origin: String,
    notice: String,
    notice_sha256: Sha256Digest,
}

/// Checks the answer to `GET /api/v1/admission/notice` against `node`: the
/// node and origin it names are the configured ones, its text hashes to the
/// digest beside it, and that digest is the admission notice this build
/// knows.
///
/// # Errors
///
/// The [`NoticeProblem`] naming the first failed check.
pub fn check_notice(body: &[u8], node: &StratumNode) -> Result<Notice, NoticeProblem> {
    let wire: WireNotice = serde_json::from_slice(body).map_err(|_| NoticeProblem::Unreadable)?;
    if wire.node.to_string() != node.node() {
        return Err(NoticeProblem::OtherNode);
    }
    if wire.origin != node.origin() {
        return Err(NoticeProblem::OtherOrigin);
    }
    let received = Sha256Digest::of(wire.notice.as_bytes());
    if received != wire.notice_sha256 {
        return Err(NoticeProblem::HashMismatch);
    }
    if received != admission_notice_v1_sha256() {
        return Err(NoticeProblem::UnknownNotice);
    }
    Ok(Notice {
        node: wire.node,
        text: wire.notice,
        sha256: received,
    })
}

/// The exact body of `POST /api/v1/admission/redeem`: the admission claim
/// for `invitation`, naming the checked notice's node and digest and `me` as
/// the subject.
pub fn redeem_body(notice: &Notice, me: &DidNostr, invitation: InvitationId) -> Vec<u8> {
    AdmissionClaim::new(AdmissionFields {
        node: notice.node,
        subject: *me,
        invitation,
        notice_sha256: notice.sha256,
    })
    .into_bytes()
}

/// The exact body of `POST /api/v1/admission/confirm`.
pub fn confirm_body(node: &DidNostr, operation_id: &OperationId) -> Vec<u8> {
    serde_json::json!({ "node": node, "operation_id": operation_id })
        .to_string()
        .into_bytes()
}

/// A membership as the node reports it, from `operation`, `redeem` or
/// `confirm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    /// The membership's operation, named when confirming. `None` in a
    /// confirmation's answer, which does not carry it.
    pub operation_id: Option<OperationId>,
    /// Whose membership it is.
    pub did: DidNostr,
    /// Its state.
    pub state: MemberState,
    /// The pod's address; empty while the membership is only reserved.
    pub pod_url: String,
    /// The node's last provisioning error, made plain.
    pub last_error: Option<String>,
}

#[derive(Deserialize)]
struct WireOperation {
    #[serde(default)]
    operation_id: Option<OperationId>,
    did: DidNostr,
    state: MemberState,
    pod_url: String,
    #[serde(default)]
    last_error: Option<String>,
}

/// Reads a membership answer, or `None` when it is not one (including a
/// member state this build does not know).
pub fn parse_operation(body: &[u8]) -> Option<Operation> {
    let wire: WireOperation = serde_json::from_slice(body).ok()?;
    Some(Operation {
        operation_id: wire.operation_id,
        did: wire.did,
        state: wire.state,
        pod_url: wire.pod_url,
        last_error: wire.last_error.as_deref().map(plain),
    })
}

/// Why a membership answer is not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationProblem {
    /// It is about another key.
    OtherMember,
    /// It names a pod other than this key's pod on the configured origin.
    OtherPod,
}

impl fmt::Display for OperationProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OtherMember => "The node answered about a different key.",
            Self::OtherPod => "The node reports a pod address that is not your pod on it.",
        })
    }
}

impl std::error::Error for OperationProblem {}

/// Checks that a membership answer is about `me` and names `me`'s pod on
/// `node`. A membership still `reserved` may leave the address empty.
///
/// # Errors
///
/// The [`OperationProblem`] naming the failed check.
pub fn check_operation(
    operation: &Operation,
    me: &DidNostr,
    node: &StratumNode,
) -> Result<(), OperationProblem> {
    if operation.did != *me {
        return Err(OperationProblem::OtherMember);
    }
    let expected = format!("{}{}", node.origin(), PodPath::pod_root(me));
    let pending = operation.state == MemberState::Reserved && operation.pod_url.is_empty();
    if operation.pod_url != expected && !pending {
        return Err(OperationProblem::OtherPod);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use stratum_node_core::ADMISSION_NOTICE_V1;

    use super::*;

    const NODE_HEX: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const ME: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const ORIGIN: &str = "https://stratum.example";

    fn node() -> StratumNode {
        StratumNode::new(ORIGIN, &format!("did:nostr:{NODE_HEX}")).expect("valid")
    }

    fn me() -> DidNostr {
        DidNostr::from_hex(ME).expect("valid")
    }

    fn notice_body(node_hex: &str, origin: &str, text: &str, sha: &str) -> Vec<u8> {
        serde_json::json!({
            "node": format!("did:nostr:{node_hex}"),
            "origin": origin,
            "notice": text,
            "notice_sha256": sha,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn routes_are_under_the_configured_origin() {
        assert_eq!(
            AdmissionRoute::Redeem.url(&node()).as_str(),
            "https://stratum.example/api/v1/admission/redeem"
        );
        assert_eq!(
            AdmissionRoute::Notice.url(&node()).as_str(),
            "https://stratum.example/api/v1/admission/notice"
        );
    }

    #[test]
    fn the_known_notice_for_the_configured_node_is_accepted() {
        let sha = admission_notice_v1_sha256().to_hex();
        let notice = check_notice(
            &notice_body(NODE_HEX, ORIGIN, ADMISSION_NOTICE_V1, &sha),
            &node(),
        )
        .expect("accepted");
        assert_eq!(notice.text, ADMISSION_NOTICE_V1);
        assert_eq!(notice.node.to_hex(), NODE_HEX);
    }

    #[test]
    fn a_notice_failing_any_pin_is_refused() {
        let sha = admission_notice_v1_sha256().to_hex();
        let other = "Different words.";
        let other_sha = Sha256Digest::of(other.as_bytes()).to_hex();
        for (body, problem) in [
            (
                notice_body(ME, ORIGIN, ADMISSION_NOTICE_V1, &sha),
                NoticeProblem::OtherNode,
            ),
            (
                notice_body(
                    NODE_HEX,
                    "https://elsewhere.example",
                    ADMISSION_NOTICE_V1,
                    &sha,
                ),
                NoticeProblem::OtherOrigin,
            ),
            (
                notice_body(NODE_HEX, &format!("{ORIGIN}/"), ADMISSION_NOTICE_V1, &sha),
                NoticeProblem::OtherOrigin,
            ),
            (
                notice_body(NODE_HEX, ORIGIN, other, &sha),
                NoticeProblem::HashMismatch,
            ),
            (
                notice_body(NODE_HEX, ORIGIN, other, &other_sha),
                NoticeProblem::UnknownNotice,
            ),
            (b"{}".to_vec(), NoticeProblem::Unreadable),
            (b"<html>".to_vec(), NoticeProblem::Unreadable),
        ] {
            assert_eq!(check_notice(&body, &node()), Err(problem));
        }
    }

    #[test]
    fn invitations_are_32_lowercase_hex_and_found_in_the_fragment() {
        let id = "00112233445566778899aabbccddeeff";
        assert!(parse_invitation(&format!(" {id}\n")).is_ok());
        assert!(parse_invitation(&id.to_uppercase()).is_err());
        assert!(parse_invitation("").is_err());
        assert_eq!(
            invitation_from_fragment(&format!("#stratum-join={id}")).map(|i| i.to_string()),
            Some(id.to_owned())
        );
        assert!(invitation_from_fragment(&format!("tab=x&stratum-join={id}")).is_some());
        assert!(invitation_from_fragment("#stratum-join=nope").is_none());
        assert!(invitation_from_fragment(&format!("#other={id}")).is_none());
        assert_eq!(
            fragment_without_invitation(&format!("#stratum-join={id}")),
            ""
        );
        assert_eq!(
            fragment_without_invitation(&format!("#a=1&stratum-join={id}&b=2")),
            "a=1&b=2"
        );
    }

    #[test]
    fn the_join_fragment_is_always_stripped_and_kept_only_when_valid() {
        let id = "00112233445566778899aabbccddeeff";
        let (kept, rest) = split_join_fragment(&format!("#stratum-join={id}"));
        assert_eq!(kept.map(|i| i.to_string()), Some(id.to_owned()));
        assert_eq!(rest.as_deref(), Some(""));
        // A malformed value is stripped too, and nothing is kept.
        let (kept, rest) = split_join_fragment("#a=1&stratum-join=BAD");
        assert_eq!(kept, None);
        assert_eq!(rest.as_deref(), Some("a=1"));
        let (kept, rest) = split_join_fragment("#stratum-join");
        assert_eq!((kept, rest.as_deref()), (None, Some("")));
        // No entry: leave the address alone.
        assert_eq!(split_join_fragment("#top"), (None, None));
        assert_eq!(split_join_fragment(""), (None, None));
    }

    #[test]
    fn member_did_needs_lowercase_hex_of_a_valid_key() {
        assert_eq!(member_did(ME), Some(me()));
        assert_eq!(member_did(&ME.to_uppercase()), None);
        assert_eq!(member_did(&ME[..63]), None);
        assert_eq!(member_did(&"0".repeat(64)), None);
    }

    #[test]
    fn the_redeem_body_passes_the_nodes_own_claim_checks() {
        let sha = admission_notice_v1_sha256().to_hex();
        let notice = check_notice(
            &notice_body(NODE_HEX, ORIGIN, ADMISSION_NOTICE_V1, &sha),
            &node(),
        )
        .expect("accepted");
        let invitation = parse_invitation("00112233445566778899aabbccddeeff").expect("valid");
        let body = redeem_body(&notice, &me(), invitation);
        // What `stratum-controller`'s redeem route does with the body.
        let claim = AdmissionClaim::parse(&body).expect("an admission claim");
        claim
            .check(&notice.node, &me(), &admission_notice_v1_sha256())
            .expect("accepted by the controller's check");
        assert_eq!(claim.invitation(), invitation);
        // Another signer is refused by the same check.
        let other = DidNostr::from_hex(NODE_HEX).expect("valid");
        assert!(claim
            .check(&notice.node, &other, &admission_notice_v1_sha256())
            .is_err());
    }

    #[test]
    fn the_confirm_body_has_exactly_the_two_fields_the_controller_reads() {
        let op: OperationId = "admission-00112233445566778899aabbccddeeff"
            .parse()
            .expect("valid");
        let body = confirm_body(&node_did(), &op);
        let value: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 2);
        assert_eq!(object["node"], format!("did:nostr:{NODE_HEX}"));
        assert_eq!(object["operation_id"], op.as_str());
    }

    fn node_did() -> DidNostr {
        DidNostr::from_hex(NODE_HEX).expect("valid")
    }

    fn operation_body(did: &str, state: &str, pod_url: &str) -> Vec<u8> {
        serde_json::json!({
            "operation_id": "admission-00112233445566778899aabbccddeeff",
            "did": format!("did:nostr:{did}"),
            "state": state,
            "pod_url": pod_url,
            "last_error": "pod\u{7} slow",
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn operations_must_be_about_me_and_my_pod_here() {
        let pod = format!("{ORIGIN}/pods/{ME}/");
        let ok = parse_operation(&operation_body(ME, "active", &pod)).expect("parses");
        assert_eq!(ok.last_error.as_deref(), Some("pod slow"));
        assert_eq!(check_operation(&ok, &me(), &node()), Ok(()));
        let reserved = parse_operation(&operation_body(ME, "reserved", "")).expect("parses");
        assert_eq!(check_operation(&reserved, &me(), &node()), Ok(()));
        let empty_active = parse_operation(&operation_body(ME, "active", "")).expect("parses");
        assert_eq!(
            check_operation(&empty_active, &me(), &node()),
            Err(OperationProblem::OtherPod)
        );
        let theirs = parse_operation(&operation_body(NODE_HEX, "active", &pod)).expect("parses");
        assert_eq!(
            check_operation(&theirs, &me(), &node()),
            Err(OperationProblem::OtherMember)
        );
        assert!(parse_operation(&operation_body(ME, "frozen", "")).is_none());
        assert!(parse_operation(b"{}").is_none());
        // A confirmation's answer has no operation id.
        let confirmed = serde_json::json!({
            "did": format!("did:nostr:{ME}"), "state": "active", "pod_url": pod,
        });
        let parsed = parse_operation(confirmed.to_string().as_bytes()).expect("parses");
        assert_eq!(parsed.operation_id, None);
    }
}
