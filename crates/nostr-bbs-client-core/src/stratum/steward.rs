//! Issuing a Stratum invitation as a steward: a forum administrator whose key
//! the node lists in `membership.stewards`.
//!
//! One public route, `POST /api/v1/steward/invitations`, signed by the
//! steward's own key in the browser. The node issues a short-lived invitation
//! bound to the member's key, within its free capacity, and the forum hands
//! the member a join link that opens their private storage card
//! (`#stratum-join=<invitation>`).
//!
//! The route is Stratum's forum tier, released in 0.1.0-alpha.14 (release
//! commit `3e180b6`). No published crate exposes its request and answer
//! types: they are private to `stratum-controller`, which is not published,
//! and the published `stratum-node-cli` keeps its own copies private and
//! does not build for wasm32 (a native TLS stack and terminal handling). So
//! the shapes here are local copies of the controller's `IssueRequest` and
//! `IssueResponse` (`stratum-controller/src/api/steward.rs` at `3e180b6`),
//! with the published `stratum-node-core` 0.1.0-alpha.14 types for their
//! fields. A test compares them with a hand-written mirror of the
//! controller's declarations, checked against its source by review; it
//! catches drift in these copies, not a change on the node.
//!
//! The node's gate answers the route first, in this order (Stratum FT75):
//! no NIP-98 `Authorization`, or one that does not parse (401
//! `unauthorized`, `WWW-Authenticate: Nostr`); a claimed author that is a
//! listed application key (403 `app_forbidden`); a signature that does not
//! verify over the node's URL (401 `unauthorized`, one answer whatever key
//! the request claims); a validly signed, fresh key that is not a steward in
//! force (403 `forbidden`); a body over 64 KiB (413); a `payload` tag that
//! is not the body's digest (401); then the steward's own window, counted
//! once per new event, or a gate-wide resend window for the same event again
//! or a stale one (429 `too_many_requests` with `Retry-After` from either).
//! Signature checks draw on a gate-wide budget that every request spends;
//! while it is spent, a validly signed key that is not a steward gets the
//! same 401 as a bad signature, unchecked, and a steward is still checked.
//! The controller then checks again: signature (401); signer not a steward
//! (403 `forbidden`, the same body as the gate's, with nothing written);
//! stored answer for a retry; the body (400); and only then whether
//! invitations are on, the lifetime, and the subject, capacity and
//! workspace (see [`issue_refusal`]).
//!
//! So 403 `forbidden` only ever means "validly signed, fresh, not a
//! steward", and a 401 means either that our signature was not accepted or
//! that the gate's signature budget is spent; it is never an answer about
//! stewardship. A signed request with an empty object as its body tells a
//! steward (400, or 429 when a window is spent) from anyone else (403)
//! without issuing anything: that is [`probe_body`]. Each probe spends one
//! request from the steward's own per-minute window
//! (`limits.admission_requests_per_minute`); no one else's requests touch it.
//!
//! After a 429, a retry signs a new event (a fresh `created_at` and nonce,
//! as every [`super::signed_fetch`] does) with the same `operation_id`, so
//! the node answers it from the steward's window, or with the stored answer
//! if the first attempt was issued; identical bytes are never resent.

use std::fmt;

use nostr_bbs_config::stratum::StratumNode;
use serde::{Deserialize, Serialize};
use stratum_node_core::{DidNostr, InvitationId, OperationId};

use super::admission::JOIN_FRAGMENT_KEY;
use super::reply::{Failure, Reply};
use super::StratumUrl;

/// The steward route's path.
pub const STEWARD_INVITATIONS_PATH: &str = "/api/v1/steward/invitations";

/// The steward route on `node`.
pub fn steward_url(node: &StratumNode) -> StratumUrl {
    StratumUrl(format!("{}{STEWARD_INVITATIONS_PATH}", node.origin()))
}

/// The body of the steward probe: an empty object, which a steward's request
/// fails at the controller's body check (400) and anyone else's at the
/// gate's steward check (403), so nothing is ever issued by it.
pub fn probe_body() -> Vec<u8> {
    b"{}".to_vec()
}

/// What the probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StewardStatus {
    /// This key is a steward of the node.
    Steward,
    /// This key is not a steward (or no steward is listed).
    NotSteward,
    /// The node could not be asked; the text says why.
    Trouble(String),
}

/// The probe's reason for a 401: the node gives it both to a signature it
/// did not accept and, while its gate-wide signature budget is spent, to a
/// validly signed key that is not a steward.
const PROBE_UNAUTHORIZED: &str = "the node answered 401: either it did not accept the \
     signature (check this device's clock), or its signature-check budget is spent for now and \
     it gave a non-steward key that answer. The steward panel stays hidden; the check is not \
     retried, and the node is not asked again until the admin members list is next opened \
     from another view.";

/// Reads the answer to the probe. A 401 is [`StewardStatus::Trouble`]: the
/// caller asks once each time the panel is shown and does not retry.
pub fn probe_outcome(result: &Result<Reply, Failure>) -> StewardStatus {
    match result {
        Err(failure) => StewardStatus::Trouble(failure.describe()),
        Ok(reply) if reply.status == 400 => StewardStatus::Steward,
        // The gate counts the steward window, and the resend window, only
        // after the signature, steward and payload checks, so only a
        // steward sees either.
        Ok(reply) if reply.status == 429 && reply.refusal().is("too_many_requests") => {
            StewardStatus::Steward
        }
        // The gate's answer to a key it does not list, or the controller's
        // when the steward was removed since the gate last read the list:
        // one body for both.
        Ok(reply) if reply.status == 403 && reply.refusal().is("forbidden") => {
            StewardStatus::NotSteward
        }
        // 404: a node without the steward route (alpha.13 and earlier).
        Ok(reply) if reply.status == 404 => StewardStatus::NotSteward,
        // Either our signature was not accepted, or the gate's signature
        // budget is spent and it answered a validly signed non-steward with
        // the same 401. Neither says whether this key is a steward.
        Ok(reply) if reply.status == 401 => StewardStatus::Trouble(PROBE_UNAUTHORIZED.to_owned()),
        Ok(reply) => StewardStatus::Trouble(reply.refusal().describe()),
    }
}

/// The node's `IssueRequest`.
#[derive(Serialize)]
struct IssueRequest<'a> {
    node: &'a DidNostr,
    operation_id: &'a OperationId,
    subject: &'a DidNostr,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<u64>,
}

/// The node's `IssueResponse`. Unknown fields are ignored, as Stratum's own
/// CLI ignores them: a node upgraded apart from the forum may add one, and
/// [`check_issued`] checks every field the forum relies on.
#[derive(Deserialize)]
struct IssueResponse {
    invitation: InvitationId,
    subject: DidNostr,
    expires_at: u64,
    origin: String,
    node: DidNostr,
    join_url: String,
}

/// The operation id for one issue: `forum-<first 24 hex of the subject>-
/// <unix seconds>`. Keep it for the attempt and reuse it for a retry; the
/// node answers a retry with the same invitation.
pub fn operation_id_for(subject: &DidNostr, now_secs: u64) -> OperationId {
    let hex = subject.to_hex();
    format!("forum-{}-{now_secs}", &hex[..24])
        .parse()
        .expect("forum-, 24 hex digits, - and decimal digits is a valid operation id")
}

/// The exact body of the issue request. The node DID is the configured one,
/// which the notice check has already confirmed. With `expires_in` `None`
/// the node gives the invitation its longest steward lifetime
/// (`membership.steward_invitation_ttl_secs`, one day by default); a value
/// must lie between 60 seconds and that.
pub fn issue_body(
    node: &DidNostr,
    operation_id: &OperationId,
    subject: &DidNostr,
    expires_in: Option<u64>,
) -> Vec<u8> {
    serde_json::to_vec(&IssueRequest {
        node,
        operation_id,
        subject,
        expires_in,
    })
    .expect("serialising DIDs, an operation id and an integer cannot fail")
}

/// An invitation the node issued, checked against what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The invitation.
    pub invitation: InvitationId,
    /// The member it is bound to.
    pub subject: DidNostr,
    /// When it expires, in Unix seconds.
    pub expires_at: u64,
    /// The node's own join page for it, the fallback for NIP-07 members.
    pub node_join_url: String,
}

/// Why an issue answer is not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueProblem {
    /// Not the answer's shape.
    Unreadable,
    /// It names another member, node or origin, or a join link not built
    /// from them.
    Mismatch,
}

impl fmt::Display for IssueProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "The node's answer is not an invitation.",
            Self::Mismatch => {
                "The node's answer names a different member, node or address, so it was not used."
            }
        })
    }
}

impl std::error::Error for IssueProblem {}

/// Checks a 201 answer as the node's own CLI does: it names `subject`, the
/// configured node and origin, and a join link built from them.
///
/// # Errors
///
/// The [`IssueProblem`] naming the failed check.
pub fn check_issued(
    body: &[u8],
    node: &StratumNode,
    subject: &DidNostr,
) -> Result<Issued, IssueProblem> {
    let wire: IssueResponse = serde_json::from_slice(body).map_err(|_| IssueProblem::Unreadable)?;
    let join_url = format!("{}/#/join/{}", node.origin(), wire.invitation);
    if wire.subject != *subject
        || wire.node.to_string() != node.node()
        || wire.origin != node.origin()
        || wire.join_url != join_url
    {
        return Err(IssueProblem::Mismatch);
    }
    Ok(Issued {
        invitation: wire.invitation,
        subject: wire.subject,
        expires_at: wire.expires_at,
        node_join_url: join_url,
    })
}

/// Whether the next attempt at the same member keeps this attempt's
/// operation id, after an issue that did not end with a usable invitation.
///
/// Keep it whenever the node may have issued: a retry with the same id gets
/// the stored answer, while a new id would issue a second invitation, which
/// holds a second capacity slot until it expires (the node does not refuse a
/// second invitation for a subject). Clear it only after a refusal that
/// wrote nothing.
pub fn keep_operation_after(result: &Result<Reply, Failure>) -> bool {
    match result {
        Err(_) => true,
        // The node refused before writing: every 4xx but a busy window
        // (signature, steward, body, subject, capacity, an operation id that
        // clashes), and a runner that is still starting.
        Ok(reply) if reply.status == 429 => true,
        Ok(reply) if (400..500).contains(&reply.status) => false,
        Ok(reply) if reply.status == 503 && reply.refusal().is("runner_unavailable") => false,
        // A success not used (it named something else), a gateway that lost
        // the controller's answer (502, 504), a controller failure (500),
        // any other 503, or anything unexpected: the outcome is unknown.
        Ok(_) => true,
    }
}

/// A sentence for a refused issue. Each refusal the node gives on this route
/// has its own.
///
/// The node decides the subject in one step, with nothing written on a
/// refusal: the steward's own key is 403 `self_invitation`; a key whose
/// membership the node's administrator ended (removed or cancelled) is 409
/// `subject_removed`, whatever data it left; a key that is a member in any
/// other state is 409 `subject_is_member`. Earlier pod data never reaches a
/// steward as a refusal of its own.
pub fn issue_refusal(reply: &Reply) -> String {
    let refusal = reply.refusal();
    match (reply.status, refusal.code.as_str()) {
        (403, "forbidden") => {
            "Your key is not a steward of the storage node, so it cannot issue invitations."
                .to_owned()
        }
        (403, "self_invitation") => {
            "That is your own key. A steward cannot invite itself; ask the node's administrator."
                .to_owned()
        }
        (409, "subject_removed") => {
            "The node's administrator ended this key's membership, so only the node's \
             administrator can invite it again."
                .to_owned()
        }
        (409, "subject_is_member") => {
            "This key is already a member of the storage node (possibly still joining, or \
             suspended), so it needs no invitation."
                .to_owned()
        }
        (503, "runner_unavailable") => {
            "The storage node is still starting up and wrote nothing. Try again shortly.".to_owned()
        }
        (409, "no_capacity") => {
            "The storage node has no free membership slots left (every slot is held or already \
             promised to an unexpired invitation)."
                .to_owned()
        }
        (403, "invitations_disabled") => {
            "The storage node is not accepting new members at the moment.".to_owned()
        }
        (409, "workspace_present") => {
            "The storage node still holds an earlier workspace for this key. Its operator must \
             wipe it first."
                .to_owned()
        }
        (409, "conflict") => {
            "That invitation attempt clashed with an earlier one. Start a new attempt.".to_owned()
        }
        (400, _) => format!(
            "The storage node refused the request: {}.",
            if refusal.message.is_empty() {
                "bad request"
            } else {
                refusal.message.as_str()
            }
        ),
        _ => refusal.describe(),
    }
}

/// The forum link that delivers `invitation` to its member: the forum's
/// private-storage page with `#stratum-join=<invitation>`. `pods_page` is the
/// absolute URL of that page, with no fragment.
pub fn forum_join_link(pods_page: &str, invitation: &InvitationId) -> String {
    let page = pods_page.split('#').next().unwrap_or(pods_page);
    format!("{page}#{JOIN_FRAGMENT_KEY}={invitation}")
}

/// The direct message carrying an invitation to its member, saying how long
/// it lasts from `now_secs`.
pub fn invitation_message(forum_link: &str, issued: &Issued, now_secs: u64) -> String {
    format!(
        "You are invited to private storage on this forum's storage node. Open this link while \
         signed in with this account to join: {forum_link}\n\nIf you sign in with a browser \
         extension instead, you can also join on the node's own page: {}\n\nThe invitation \
         works only for your key and expires {}.",
        issued.node_join_url,
        lifetime_words(issued.expires_at, now_secs)
    )
}

/// "in about N hours" (or minutes, or days), rounded up; "now" once past.
pub fn lifetime_words(expires_at: u64, now_secs: u64) -> String {
    let left = expires_at.saturating_sub(now_secs);
    if left == 0 {
        return "now".to_owned();
    }
    let (n, unit) = if left < 3600 {
        (left.div_ceil(60), "minute")
    } else if left < 2 * 86_400 {
        (left.div_ceil(3600), "hour")
    } else {
        (left.div_ceil(86_400), "day")
    };
    let plural = if n == 1 { "" } else { "s" };
    format!("in about {n} {unit}{plural}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_HEX: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const MEMBER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const OTHER: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const ORIGIN: &str = "https://stratum.example";
    const INVITATION: &str = "00112233445566778899aabbccddeeff";

    fn node() -> StratumNode {
        StratumNode::new(ORIGIN, &format!("did:nostr:{NODE_HEX}")).expect("valid")
    }

    fn did(hex: &str) -> DidNostr {
        DidNostr::from_hex(hex).expect("valid")
    }

    fn reply(status: u16, code: Option<&str>, message: &str) -> Reply {
        Reply {
            status,
            body: code
                .map(|c| serde_json::json!({"error": {"code": c, "message": message}}).to_string())
                .unwrap_or_default()
                .into_bytes(),
            ..Reply::default()
        }
    }

    fn answer(subject: &str, node_hex: &str, origin: &str, join_url: Option<String>) -> Vec<u8> {
        serde_json::json!({
            "invitation": INVITATION,
            "subject": format!("did:nostr:{subject}"),
            "expires_at": 1_765_086_400u64,
            "origin": origin,
            "node": format!("did:nostr:{node_hex}"),
            "join_url": join_url.unwrap_or_else(|| format!("{origin}/#/join/{INVITATION}")),
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn the_route_is_on_the_configured_origin() {
        assert_eq!(
            steward_url(&node()).as_str(),
            "https://stratum.example/api/v1/steward/invitations"
        );
    }

    #[test]
    fn the_probe_tells_a_steward_from_anyone_else_without_issuing() {
        assert_eq!(probe_body(), b"{}");
        assert_eq!(
            probe_outcome(&Ok(reply(400, Some("bad_request"), "body"))),
            StewardStatus::Steward
        );
        assert_eq!(
            probe_outcome(&Ok(reply(
                403,
                Some("forbidden"),
                "signer is not a steward"
            ))),
            StewardStatus::NotSteward
        );
        assert_eq!(
            probe_outcome(&Ok(reply(404, Some("not_found"), ""))),
            StewardStatus::NotSteward
        );
        assert!(matches!(
            probe_outcome(&Ok(reply(401, Some("unauthorized"), ""))),
            StewardStatus::Trouble(_)
        ));
    }

    /// The node's own shapes for the steward route, as the alpha.14
    /// controller declares them (`stratum-controller/src/api/steward.rs`,
    /// release commit `3e180b6`): its `IssueRequest` refuses unknown fields.
    /// No published crate exposes these types, so this mirrors them, field
    /// for field, with the published `stratum-node-core` 0.1.0-alpha.14
    /// field types. It pins the copies above to the node's declarations; it
    /// is not a round trip through the node's own types.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NodeIssueRequest {
        node: DidNostr,
        operation_id: OperationId,
        subject: DidNostr,
        expires_in: Option<u64>,
    }

    /// The alpha.14 controller's `IssueResponse`, in its field order.
    #[derive(Serialize)]
    struct NodeIssueResponse {
        invitation: InvitationId,
        subject: DidNostr,
        expires_at: u64,
        origin: String,
        node: DidNostr,
        join_url: String,
    }

    #[test]
    fn the_local_copies_match_the_alpha_14_controllers_shapes() {
        let op = operation_id_for(&did(MEMBER), 1_765_000_000);
        for expires_in in [None, Some(3600)] {
            let body = issue_body(&did(NODE_HEX), &op, &did(MEMBER), expires_in);
            let parsed: NodeIssueRequest =
                serde_json::from_slice(&body).expect("the node's IssueRequest accepts the body");
            assert_eq!(parsed.node, did(NODE_HEX));
            assert_eq!(parsed.operation_id, op);
            assert_eq!(parsed.subject, did(MEMBER));
            assert_eq!(parsed.expires_in, expires_in);
        }
        let invitation: InvitationId = INVITATION.parse().expect("valid");
        let answer = serde_json::to_vec(&NodeIssueResponse {
            invitation,
            subject: did(MEMBER),
            expires_at: 1_765_086_400,
            origin: ORIGIN.to_owned(),
            node: did(NODE_HEX),
            join_url: format!("{ORIGIN}/#/join/{invitation}"),
        })
        .expect("serialises");
        let issued = check_issued(&answer, &node(), &did(MEMBER)).expect("the node's 201 is read");
        assert_eq!(issued.invitation, invitation);
        assert_eq!(issued.expires_at, 1_765_086_400);
    }

    #[test]
    fn the_probe_reads_the_gates_own_answers() {
        // The gate's 403 to a key it does not list as a steward: the same
        // bytes as the controller's (Stratum FT33, FT75).
        let gate_403 = Reply {
            status: 403,
            body: br#"{"error":{"code":"forbidden","message":"signer is not a steward of this node"}}"#
                .to_vec(),
            ..Reply::default()
        };
        assert_eq!(probe_outcome(&Ok(gate_403)), StewardStatus::NotSteward);
        // The gate's two 401s on this route (alpha.14, FT75): no or a
        // malformed `Authorization`, and a signature that does not verify.
        // The second is also what a validly signed non-steward gets while
        // the gate-wide signature budget is spent, so a 401 no longer means
        // our request was wrong. The panel stays hidden either way; the
        // reason says both, and does not blame the clock alone.
        for message in [
            "a signed request is required",
            "signed request is not valid",
        ] {
            let gate_401 = Reply {
                status: 401,
                body: format!(r#"{{"error":{{"code":"unauthorized","message":"{message}"}}}}"#)
                    .into_bytes(),
                ..Reply::default()
            };
            let StewardStatus::Trouble(why) = probe_outcome(&Ok(gate_401)) else {
                panic!("a 401 is never an answer to the probe: {message}");
            };
            assert!(why.contains("signature"), "{why}");
            assert!(why.contains("budget"), "{why}");
            assert!(why.contains("not asked again"), "{why}");
        }
        // The gate counts a steward's own window only after it has found the
        // key in its steward list and verified the signature and payload, so
        // its 429 answers the probe: a steward, just busy.
        let gate_429 = Reply {
            status: 429,
            body:
                br#"{"error":{"code":"too_many_requests","message":"too many admission requests"}}"#
                    .to_vec(),
            retry_after: Some("30".into()),
            ..Reply::default()
        };
        assert_eq!(probe_outcome(&Ok(gate_429)), StewardStatus::Steward);
        // A pod route's 429 code is not the steward window's.
        assert!(matches!(
            probe_outcome(&Ok(reply(429, Some("rate_limited"), ""))),
            StewardStatus::Trouble(_)
        ));
        // An application key is refused before the steward check: trouble.
        assert!(matches!(
            probe_outcome(&Ok(reply(403, Some("app_forbidden"), ""))),
            StewardStatus::Trouble(_)
        ));
        assert!(matches!(
            probe_outcome(&Err(Failure::Unreachable)),
            StewardStatus::Trouble(_)
        ));
    }

    #[test]
    fn the_issue_body_is_the_nodes_request_shape() {
        let op = operation_id_for(&did(MEMBER), 1_765_000_000);
        assert_eq!(op.as_str(), "forum-79be667ef9dcbbac55a06295-1765000000");
        let body = issue_body(&did(NODE_HEX), &op, &did(MEMBER), Some(3600));
        let value: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 4);
        assert_eq!(object["node"], format!("did:nostr:{NODE_HEX}"));
        assert_eq!(object["subject"], format!("did:nostr:{MEMBER}"));
        assert_eq!(object["operation_id"], op.as_str());
        assert_eq!(object["expires_in"], 3600);
        // Without a lifetime the member is omitted, as the node's CLI sends.
        let bare = issue_body(&did(NODE_HEX), &op, &did(MEMBER), None);
        let value: serde_json::Value = serde_json::from_slice(&bare).expect("json");
        assert_eq!(value.as_object().expect("object").len(), 3);
    }

    #[test]
    fn an_issued_invitation_must_match_what_was_asked() {
        let ok = check_issued(
            &answer(MEMBER, NODE_HEX, ORIGIN, None),
            &node(),
            &did(MEMBER),
        )
        .expect("matches");
        assert_eq!(ok.invitation.to_string(), INVITATION);
        assert_eq!(ok.node_join_url, format!("{ORIGIN}/#/join/{INVITATION}"));
        for body in [
            answer(OTHER, NODE_HEX, ORIGIN, None),
            answer(MEMBER, OTHER, ORIGIN, None),
            answer(MEMBER, NODE_HEX, "https://elsewhere.example", None),
            answer(
                MEMBER,
                NODE_HEX,
                ORIGIN,
                Some("https://evil.example/#/join/x".into()),
            ),
        ] {
            assert_eq!(
                check_issued(&body, &node(), &did(MEMBER)),
                Err(IssueProblem::Mismatch)
            );
        }
        assert_eq!(
            check_issued(b"{}", &node(), &did(MEMBER)),
            Err(IssueProblem::Unreadable)
        );
    }

    #[test]
    fn the_operation_id_is_kept_whenever_the_node_may_have_issued() {
        // Unknown outcome: the node may have written the invitation.
        for (status, code) in [
            (502, Some("bad_gateway")),
            (504, Some("gateway_timeout")),
            (500, Some("internal_error")),
            (429, Some("too_many_requests")),
            (201, None),
            (200, None),
            (503, Some("gate_unavailable")),
            (503, None),
        ] {
            assert!(
                keep_operation_after(&Ok(reply(status, code, ""))),
                "{status} {code:?} keeps the operation id"
            );
        }
        for failure in [Failure::Unreachable, Failure::TimedOut] {
            assert!(
                keep_operation_after(&Err(failure)),
                "a lost answer keeps it"
            );
        }
        // Definite refusals, with nothing written: a new attempt.
        for (status, code) in [
            (400, "bad_request"),
            (401, "unauthorized"),
            (403, "forbidden"),
            (403, "self_invitation"),
            (403, "invitations_disabled"),
            (403, "app_forbidden"),
            (409, "subject_removed"),
            (409, "subject_is_member"),
            (409, "no_capacity"),
            (409, "workspace_present"),
            (409, "conflict"),
            (413, "payload_too_large"),
            (503, "runner_unavailable"),
        ] {
            assert!(
                !keep_operation_after(&Ok(reply(status, Some(code), ""))),
                "{status} {code} clears the operation id"
            );
        }
    }

    #[test]
    fn a_newer_nodes_extra_answer_fields_are_ignored() {
        // The node is upgraded apart from the forum. A field it adds to the
        // 201 must not turn an issued invitation into an unreadable answer;
        // a retry would only return the same stored body. Stratum's own
        // CLI reads the answer the same way.
        let mut value: serde_json::Value =
            serde_json::from_slice(&answer(MEMBER, NODE_HEX, ORIGIN, None)).expect("json");
        value["issued_by"] = serde_json::json!("did:nostr:steward");
        let body = serde_json::to_vec(&value).expect("json");
        let issued = check_issued(&body, &node(), &did(MEMBER)).expect("read");
        assert_eq!(issued.invitation.to_string(), INVITATION);
        // The request carries only the node's fields: it refuses others.
        let op = operation_id_for(&did(MEMBER), 1_765_000_000);
        let request: serde_json::Value =
            serde_json::from_slice(&issue_body(&did(NODE_HEX), &op, &did(MEMBER), None))
                .expect("json");
        assert_eq!(request.as_object().expect("object").len(), 3);
    }

    #[test]
    fn each_refusal_has_its_own_sentence() {
        let cases = [
            reply(403, Some("forbidden"), ""),
            reply(409, Some("no_capacity"), ""),
            reply(403, Some("invitations_disabled"), ""),
            reply(409, Some("workspace_present"), ""),
            reply(409, Some("conflict"), ""),
            reply(
                400,
                Some("bad_request"),
                "expires_in must be between 60 and 86400 seconds",
            ),
            reply(429, Some("too_many_requests"), ""),
            reply(403, Some("self_invitation"), ""),
            reply(409, Some("subject_removed"), ""),
            reply(409, Some("subject_is_member"), ""),
            reply(503, Some("runner_unavailable"), ""),
        ];
        let texts: Vec<String> = cases.iter().map(issue_refusal).collect();
        for (i, a) in texts.iter().enumerate() {
            for b in &texts[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert!(texts[0].contains("not a steward"));
        assert!(texts[1].contains("no free membership slots"));
        assert!(texts[2].contains("not accepting new members"));
        assert!(texts[5].contains("expires_in must be between"));
        assert!(texts[6].contains("busy"));
        assert!(texts[3].contains("earlier workspace"), "{}", texts[3]);
        assert!(texts[7].contains("your own key"), "{}", texts[7]);
        assert!(
            texts[8].contains("only the node's administrator"),
            "{}",
            texts[8]
        );
        assert!(texts[9].contains("already a member"), "{}", texts[9]);
        assert!(texts[10].contains("starting up"), "{}", texts[10]);
    }

    #[test]
    fn the_nodes_own_messages_are_not_needed_for_the_new_refusals() {
        // The node's bodies, byte for byte (Stratum FT72, FT73): the
        // sentence comes from the code, so it reads the same with or
        // without the node's message.
        for (status, code, message) in [
            (403, "self_invitation", "a steward cannot invite its own key"),
            (
                409,
                "subject_removed",
                "the administrator ended this key's membership; only the administrator can invite it again",
            ),
            (409, "subject_is_member", "the key is a member of this node already"),
        ] {
            assert_eq!(
                issue_refusal(&reply(status, Some(code), message)),
                issue_refusal(&reply(status, Some(code), "")),
                "{code}"
            );
        }
    }

    #[test]
    fn the_forum_link_carries_the_invitation_in_the_fragment() {
        let id: InvitationId = INVITATION.parse().expect("valid");
        let link = forum_join_link("https://forum.example/community/pod", &id);
        assert_eq!(
            link,
            format!("https://forum.example/community/pod#stratum-join={INVITATION}")
        );
        // Any fragment on the page URL is replaced, never kept beside it.
        assert_eq!(
            forum_join_link("https://forum.example/community/pod#x", &id),
            link
        );
        // The member's card finds it there.
        let fragment = link.split_once('#').expect("fragment").1;
        assert_eq!(
            crate::stratum::admission::invitation_from_fragment(fragment),
            Some(id)
        );
        let issued = check_issued(
            &answer(MEMBER, NODE_HEX, ORIGIN, None),
            &node(),
            &did(MEMBER),
        )
        .expect("matches");
        let text = invitation_message(&link, &issued, issued.expires_at - 86_400);
        assert!(text.contains(&link));
        assert!(text.contains("in about 24 hours"), "{text}");
        assert!(
            !text.contains('?'),
            "no query string carries the invitation"
        );
    }

    #[test]
    fn lifetimes_are_said_in_round_words() {
        assert_eq!(lifetime_words(100, 100), "now");
        assert_eq!(lifetime_words(100, 200), "now");
        assert_eq!(lifetime_words(160, 100), "in about 1 minute");
        assert_eq!(lifetime_words(100 + 3599, 100), "in about 60 minutes");
        assert_eq!(lifetime_words(100 + 3601, 100), "in about 2 hours");
        assert_eq!(lifetime_words(100 + 3 * 86_400, 100), "in about 3 days");
    }
}
