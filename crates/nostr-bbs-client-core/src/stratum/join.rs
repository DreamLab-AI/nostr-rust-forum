//! Redeeming a Stratum invitation from the forum client, as a pure state
//! machine.
//!
//! The sequence is the node's own (`stratum join`, and the node's front
//! page): check the membership; redeem only if there is none; poll while the
//! node provisions; write the public profile card and its access rules if
//! they are missing; confirm. [`JoinFlow`] decides each request and reads
//! each answer; the caller sends what it is told, signed by the member's own
//! key, and feeds the answer back. Time and transport stay with the caller,
//! so every transition is tested natively.
//!
//! A redemption whose answer is lost is never sent again: the flow stops,
//! and "check again" reads the membership, which tells whether the node
//! accepted the invitation.

use nostr_bbs_config::stratum::StratumNode;
use stratum_node_core::{
    card_names_owner, profile_acl, profile_card, profile_card_path, DidNostr, InvitationId,
    MemberState, OperationId, PodPath, PROFILE_CONTENT_TYPE, PROFILE_MAX_BYTES,
};

use super::admission::{
    check_operation, confirm_body, parse_operation, redeem_body, AdmissionRoute, Notice, Operation,
};
use super::files::ANY_ACCEPT;
use super::reply::{Failure, Reply};
use super::{StratumRequest, StratumUrl, WritePrecondition};

/// How many times the flow asks again by itself while the node provisions.
pub const MAX_AUTO_POLLS: u32 = 10;

/// The waits before each automatic asking, in milliseconds.
///
/// The node's own client starts at 250 ms and doubles to 2 s; ten askings
/// cover about sixteen seconds of provisioning before the member is asked.
pub const POLL_DELAYS_MS: [u32; MAX_AUTO_POLLS as usize] =
    [250, 500, 1000, 2000, 2000, 2000, 2000, 2000, 2000, 2000];

/// The longest `Retry-After` honoured while polling, in seconds; a longer one
/// stops the flow for the member to check again.
pub const MAX_RETRY_AFTER_SECS: u64 = 30;

/// How many times a profile-card read refused while the gate catches up
/// with a new member is retried.
pub const MAX_CARD_RETRIES: u32 = 4;

/// The wait before each such retry, in milliseconds.
pub const CARD_RETRY_DELAY_MS: u32 = 1500;

/// One kind of request the flow sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// `GET /api/v1/admission/operation`.
    Operation,
    /// `POST /api/v1/admission/redeem`.
    Redeem,
    /// Read the profile card.
    ReadCard,
    /// Create the profile card.
    WriteCard,
    /// Read the card's access rules.
    ReadAcl,
    /// Create the card's access rules.
    WriteAcl,
    /// `POST /api/v1/admission/confirm`.
    Confirm,
}

/// A request for the caller to sign and send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// Which step it is; pass it back with the answer.
    pub step: Step,
    /// Where it goes.
    pub url: StratumUrl,
    /// What it is.
    pub request: StratumRequest,
}

/// Where the flow stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JoinStage {
    /// Reading the membership.
    Checking,
    /// Redeeming the invitation.
    Redeeming,
    /// The node is provisioning; the flow asks again by itself.
    Waiting,
    /// Still provisioning after the automatic askings: the member may check
    /// again.
    Stalled,
    /// An answer was lost or a step failed part-way: the member may check
    /// again, which only reads.
    Lost,
    /// Writing the profile card and its access rules.
    Profile,
    /// Confirming the membership.
    Confirming,
    /// Joined.
    Done,
    /// Refused; this flow is over. A new one may start.
    Refused,
}

/// What the caller does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Sign and send this now.
    Send(Planned),
    /// Wait, then sign and send this.
    SendAfter {
        /// The wait, in milliseconds.
        delay_ms: u32,
        /// The request.
        planned: Planned,
    },
    /// The member is now an active member.
    Joined,
    /// Stop and show the message; see the stage for what the member can do.
    Stop {
        /// [`JoinStage::Stalled`], [`JoinStage::Lost`] or [`JoinStage::Refused`].
        stage: JoinStage,
        /// A sentence for the member.
        message: String,
    },
    /// The answer was not for the request the flow is waiting on.
    Ignore,
}

/// One member's join, from the first membership read to confirmation.
#[derive(Debug, Clone)]
pub struct JoinFlow {
    node: StratumNode,
    me: DidNostr,
    notice: Notice,
    invitation: Option<InvitationId>,
    stage: JoinStage,
    awaiting: Option<Step>,
    operation_id: Option<OperationId>,
    polls: u32,
    card_retries: u32,
    redeem_sent: bool,
    last_error: Option<String>,
}

impl JoinFlow {
    /// Starts a join for `me` on `node`, after the member accepted `notice`.
    ///
    /// With an invitation the flow redeems it if the key holds no membership
    /// yet; without one it can only finish a membership already begun. The
    /// first request is always a membership read, so a half-finished join
    /// resumes instead of spending a second invitation.
    pub fn begin(
        node: StratumNode,
        me: DidNostr,
        notice: Notice,
        invitation: Option<InvitationId>,
    ) -> (Self, Next) {
        let mut flow = Self {
            node,
            me,
            notice,
            invitation,
            stage: JoinStage::Checking,
            awaiting: None,
            operation_id: None,
            polls: 0,
            card_retries: 0,
            redeem_sent: false,
            last_error: None,
        };
        let next = flow.send(flow.plan_operation());
        (flow, next)
    }

    /// Where the flow stands.
    pub fn stage(&self) -> JoinStage {
        self.stage
    }

    /// The node's last provisioning error, if it reported one.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Reads the membership again, from [`JoinStage::Stalled`] or
    /// [`JoinStage::Lost`]. Never redeems again after a redemption was sent.
    pub fn check_again(&mut self) -> Next {
        if !matches!(self.stage, JoinStage::Stalled | JoinStage::Lost) {
            return Next::Ignore;
        }
        self.stage = JoinStage::Checking;
        self.send(self.plan_operation())
    }

    /// Reads the answer to the request sent for `step`.
    ///
    /// An answer for any step other than the one the flow is waiting on is
    /// ignored, so a late or doubled answer cannot move the flow.
    pub fn on_reply(&mut self, step: Step, result: Result<Reply, Failure>) -> Next {
        if self.awaiting != Some(step) {
            return Next::Ignore;
        }
        self.awaiting = None;
        match step {
            Step::Operation => self.on_operation(result),
            Step::Redeem => self.on_redeem(result),
            Step::ReadCard => self.on_read_card(result),
            Step::WriteCard => self.on_write(result, Step::WriteCard),
            Step::ReadAcl => self.on_read_acl(result),
            Step::WriteAcl => self.on_write(result, Step::WriteAcl),
            Step::Confirm => self.on_confirm(result),
        }
    }

    fn stop(&mut self, stage: JoinStage, message: impl Into<String>) -> Next {
        self.stage = stage;
        Next::Stop {
            stage,
            message: message.into(),
        }
    }

    fn send_after(&mut self, delay_ms: u32, planned: Planned) -> Next {
        self.awaiting = Some(planned.step);
        Next::SendAfter { delay_ms, planned }
    }

    fn on_operation(&mut self, result: Result<Reply, Failure>) -> Next {
        let reply = match result {
            Ok(reply) => reply,
            Err(failure) => return self.stop(JoinStage::Lost, failure.describe()),
        };
        if reply.is_success() {
            return self.advance(&reply.body);
        }
        let refusal = reply.refusal();
        if refusal.is("suspended") {
            return self.stop(JoinStage::Refused, refusal.describe());
        }
        // `operation` and `confirm` share one node-wide bucket: wait as told
        // and ask again, within the same bound as the polling.
        if reply.status == 429 {
            let wait = refusal.retry_after.unwrap_or(2);
            if wait <= MAX_RETRY_AFTER_SECS && self.polls < MAX_AUTO_POLLS {
                self.polls += 1;
                let planned = self.plan_operation();
                let delay_ms = u32::try_from(wait.saturating_mul(1000)).unwrap_or(u32::MAX);
                return self.send_after(delay_ms, planned);
            }
            return self.stop(JoinStage::Stalled, refusal.describe());
        }
        if !matches!(reply.status, 403 | 404) {
            return self.stop(JoinStage::Stalled, refusal.describe());
        }
        // This key holds no membership.
        if self.redeem_sent {
            return self.stop(
                JoinStage::Refused,
                "This key holds no membership on the node: the invitation was not used. You can \
                 try joining again.",
            );
        }
        let Some(invitation) = self.invitation else {
            return self.stop(
                JoinStage::Refused,
                "This key holds no membership on the node. Joining needs an invitation from the \
                 forum's administrators.",
            );
        };
        self.redeem_sent = true;
        self.stage = JoinStage::Redeeming;
        let body = redeem_body(&self.notice, &self.me, invitation);
        self.send(Planned {
            step: Step::Redeem,
            url: AdmissionRoute::Redeem.url(&self.node),
            request: StratumRequest::PostJson { body },
        })
    }

    fn on_redeem(&mut self, result: Result<Reply, Failure>) -> Next {
        match result {
            Ok(reply) if reply.is_success() => {
                self.polls = 0;
                self.advance(&reply.body)
            }
            Ok(reply) => {
                let message = reply.refusal().describe();
                self.stop(JoinStage::Refused, message)
            }
            Err(Failure::Signer(why)) => {
                // Nothing was sent: the invitation is untouched.
                self.redeem_sent = false;
                self.stop(JoinStage::Refused, Failure::Signer(why).describe())
            }
            Err(failure) => self.stop(
                JoinStage::Lost,
                format!(
                    "The answer to the redemption was lost ({}) The node may or may not have \
                     accepted the invitation, so it was not sent again. Check how the \
                     membership stands.",
                    failure.describe()
                ),
            ),
        }
    }

    /// Acts on the membership as the node now reports it.
    fn advance(&mut self, body: &[u8]) -> Next {
        let Some(operation) = parse_operation(body) else {
            return self.stop(JoinStage::Lost, "The node's answer is not a membership.");
        };
        if let Err(problem) = check_operation(&operation, &self.me, &self.node) {
            return self.stop(JoinStage::Refused, problem.to_string());
        }
        if let Some(id) = operation.operation_id.clone() {
            self.operation_id = Some(id);
        }
        self.last_error = operation.last_error.clone();
        match operation.state {
            MemberState::Reserved => {
                let Some(&delay) =
                    POLL_DELAYS_MS.get(usize::try_from(self.polls).unwrap_or(usize::MAX))
                else {
                    return self.stop(
                        JoinStage::Stalled,
                        "The node is still preparing your storage. Check again in a while.",
                    );
                };
                self.polls += 1;
                self.stage = JoinStage::Waiting;
                let planned = self.plan_operation();
                self.send_after(delay, planned)
            }
            MemberState::Provisioned => {
                self.stage = JoinStage::Profile;
                self.card_retries = 0;
                let planned = self.plan_read(Step::ReadCard);
                self.send(planned)
            }
            MemberState::Active => {
                self.stage = JoinStage::Done;
                Next::Joined
            }
            MemberState::Suspended => self.stop(
                JoinStage::Refused,
                "The node's operator has suspended this membership.",
            ),
            _ => self.stop(
                JoinStage::Refused,
                "This membership has ended. Ask the forum's administrators for a new invitation.",
            ),
        }
    }

    fn card_path(&self) -> PodPath {
        profile_card_path(&self.me)
    }

    fn acl_path(&self) -> PodPath {
        self.card_path()
            .acl_path()
            .expect("the profile card is a resource, which has access rules")
    }

    fn plan_read(&self, step: Step) -> Planned {
        let path = if step == Step::ReadAcl {
            self.acl_path()
        } else {
            self.card_path()
        };
        Planned {
            step,
            url: StratumUrl::for_path(&self.node, &path),
            request: StratumRequest::Get {
                accept: ANY_ACCEPT.to_owned(),
            },
        }
    }

    fn plan_write(&self, step: Step) -> Planned {
        let (path, body) = if step == Step::WriteAcl {
            (self.acl_path(), profile_acl(&self.me))
        } else {
            (self.card_path(), profile_card(&self.me))
        };
        Planned {
            step,
            url: StratumUrl::for_path(&self.node, &path),
            request: StratumRequest::Put {
                body: body.into_bytes(),
                content_type: PROFILE_CONTENT_TYPE.to_owned(),
                precondition: WritePrecondition::CreateOnly,
            },
        }
    }

    fn on_read_card(&mut self, result: Result<Reply, Failure>) -> Next {
        let reply = match result {
            Ok(reply) => reply,
            Err(failure) => return self.stop(JoinStage::Lost, failure.describe()),
        };
        if !(reply.is_success() || reply.status == 404) {
            // The gate hears of a new member a moment after the controller
            // does; until then it answers 403.
            if reply.status == 403
                && reply.refusal().is("forbidden")
                && self.card_retries < MAX_CARD_RETRIES
            {
                self.card_retries += 1;
                let planned = self.plan_read(Step::ReadCard);
                return self.send_after(CARD_RETRY_DELAY_MS, planned);
            }
            let message = reply.refusal().describe();
            return self.stop(JoinStage::Lost, message);
        }
        let card_url = StratumUrl::for_path(&self.node, &self.card_path());
        match assess_card(&reply, &self.me, card_url.as_str()) {
            Card::Missing => {
                let planned = self.plan_write(Step::WriteCard);
                self.send(planned)
            }
            // A card this client did not write is not its to replace; its
            // access rules are left unread too.
            Card::NotOurs => self.confirm(),
            Card::Ours => {
                let planned = self.plan_read(Step::ReadAcl);
                self.send(planned)
            }
        }
    }

    fn on_read_acl(&mut self, result: Result<Reply, Failure>) -> Next {
        let reply = match result {
            Ok(reply) => reply,
            Err(failure) => return self.stop(JoinStage::Lost, failure.describe()),
        };
        if reply.status == 404 {
            let planned = self.plan_write(Step::WriteAcl);
            return self.send(planned);
        }
        if !reply.is_success() {
            let message = reply.refusal().describe();
            return self.stop(JoinStage::Lost, message);
        }
        self.confirm()
    }

    fn on_write(&mut self, result: Result<Reply, Failure>, step: Step) -> Next {
        let reply = match result {
            Ok(reply) => reply,
            Err(failure) => return self.stop(JoinStage::Lost, failure.describe()),
        };
        let read = if step == Step::WriteAcl {
            Step::ReadAcl
        } else {
            Step::ReadCard
        };
        if reply.status == 412 {
            // Written meanwhile: read it again and judge what is there now.
            let planned = self.plan_read(read);
            return self.send(planned);
        }
        if !reply.is_success() {
            let message = reply.refusal().describe();
            return self.stop(JoinStage::Lost, message);
        }
        if step == Step::WriteAcl {
            self.confirm()
        } else {
            let planned = self.plan_read(Step::ReadAcl);
            self.send(planned)
        }
    }

    fn confirm(&mut self) -> Next {
        let Some(operation_id) = self.operation_id.clone() else {
            return self.stop(
                JoinStage::Lost,
                "The membership's operation is not known yet. Check again.",
            );
        };
        self.stage = JoinStage::Confirming;
        let body = confirm_body(&self.notice.node, &operation_id);
        self.send(Planned {
            step: Step::Confirm,
            url: AdmissionRoute::Confirm.url(&self.node),
            request: StratumRequest::PostJson { body },
        })
    }

    fn on_confirm(&mut self, result: Result<Reply, Failure>) -> Next {
        let reply = match result {
            Ok(reply) => reply,
            Err(failure) => return self.stop(JoinStage::Lost, failure.describe()),
        };
        if !reply.is_success() {
            let message = reply.refusal().describe();
            return self.stop(JoinStage::Lost, message);
        }
        let confirmed = parse_operation(&reply.body).filter(|operation: &Operation| {
            operation.state == MemberState::Active
                && check_operation(operation, &self.me, &self.node).is_ok()
        });
        if confirmed.is_some() {
            self.stage = JoinStage::Done;
            Next::Joined
        } else {
            self.stop(
                JoinStage::Lost,
                "The node's answer does not confirm your membership as active. Check again.",
            )
        }
    }

    fn send(&mut self, planned: Planned) -> Next {
        self.awaiting = Some(planned.step);
        Next::Send(planned)
    }

    fn plan_operation(&self) -> Planned {
        Planned {
            step: Step::Operation,
            url: AdmissionRoute::Operation.url(&self.node),
            request: StratumRequest::Get {
                accept: "application/json".to_owned(),
            },
        }
    }
}

/// The profile card as found.
enum Card {
    /// No card yet.
    Missing,
    /// A card naming this key as owner.
    Ours,
    /// Anything else: not exactly `application/ld+json`, too large, or not
    /// naming this key as its owner.
    NotOurs,
}

fn assess_card(reply: &Reply, owner: &DidNostr, card_url: &str) -> Card {
    if reply.status == 404 {
        return Card::Missing;
    }
    // The gate publishes a card only with exactly this type, so a reply with
    // a parameter (`; charset=utf-8`) is "not published", not "ours".
    let published = reply
        .content_type
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case(PROFILE_CONTENT_TYPE));
    let ours = published
        && reply.body.len() <= PROFILE_MAX_BYTES
        && (reply.body == profile_card(owner).as_bytes()
            || card_names_owner(&reply.body, owner, Some(card_url)));
    if ours {
        Card::Ours
    } else {
        Card::NotOurs
    }
}

#[cfg(test)]
mod tests {
    use stratum_node_core::{admission_notice_v1_sha256, profile_webid, ADMISSION_NOTICE_V1};

    use super::*;

    const NODE_HEX: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const ME: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const OTHER: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const ORIGIN: &str = "https://stratum.example";
    const INVITATION: &str = "00112233445566778899aabbccddeeff";
    const OP: &str = "admission-00112233445566778899aabbccddeeff";

    fn node() -> StratumNode {
        StratumNode::new(ORIGIN, &format!("did:nostr:{NODE_HEX}")).expect("valid")
    }

    fn me() -> DidNostr {
        DidNostr::from_hex(ME).expect("valid")
    }

    fn notice() -> Notice {
        Notice {
            node: DidNostr::from_hex(NODE_HEX).expect("valid"),
            text: ADMISSION_NOTICE_V1.to_owned(),
            sha256: admission_notice_v1_sha256(),
        }
    }

    fn start(invitation: bool) -> (JoinFlow, Next) {
        JoinFlow::begin(
            node(),
            me(),
            notice(),
            invitation.then(|| INVITATION.parse().expect("valid")),
        )
    }

    fn ok(status: u16, body: &[u8]) -> Result<Reply, Failure> {
        Ok(Reply {
            status,
            body: body.to_vec(),
            ..Reply::default()
        })
    }

    fn card_reply(status: u16, body: &[u8]) -> Result<Reply, Failure> {
        typed(status, body, PROFILE_CONTENT_TYPE)
    }

    fn typed(status: u16, body: &[u8], content_type: &str) -> Result<Reply, Failure> {
        Ok(Reply {
            status,
            body: body.to_vec(),
            content_type: Some(content_type.into()),
            ..Reply::default()
        })
    }

    fn refused(status: u16, code: &str) -> Result<Reply, Failure> {
        ok(
            status,
            serde_json::json!({"error": {"code": code, "message": "m"}})
                .to_string()
                .as_bytes(),
        )
    }

    fn membership(did: &str, state: &str) -> Result<Reply, Failure> {
        let pod = if state == "reserved" {
            String::new()
        } else {
            format!("{ORIGIN}/pods/{did}/")
        };
        ok(
            200,
            serde_json::json!({
                "operation_id": OP, "did": format!("did:nostr:{did}"),
                "state": state, "pod_url": pod,
            })
            .to_string()
            .as_bytes(),
        )
    }

    fn sent(next: &Next) -> &Planned {
        match next {
            Next::Send(planned) | Next::SendAfter { planned, .. } => planned,
            other => panic!("expected a request, got {other:?}"),
        }
    }

    fn step(next: &Next) -> Step {
        sent(next).step
    }

    fn stopped(next: &Next) -> (JoinStage, &str) {
        match next {
            Next::Stop { stage, message } => (*stage, message.as_str()),
            other => panic!("expected a stop, got {other:?}"),
        }
    }

    fn card_path() -> String {
        format!("{ORIGIN}{}", profile_card_path(&me()))
    }

    #[test]
    fn the_whole_join_follows_the_nodes_sequence() {
        let (mut flow, next) = start(true);
        assert_eq!(step(&next), Step::Operation);
        assert_eq!(
            sent(&next).url.as_str(),
            format!("{ORIGIN}/api/v1/admission/operation")
        );

        let next = flow.on_reply(Step::Operation, refused(403, "forbidden"));
        let redeem = sent(&next);
        assert_eq!(redeem.step, Step::Redeem);
        assert_eq!(
            redeem.url.as_str(),
            format!("{ORIGIN}/api/v1/admission/redeem")
        );
        assert_eq!(
            redeem.request,
            StratumRequest::PostJson {
                body: redeem_body(&notice(), &me(), INVITATION.parse().expect("valid"))
            }
        );
        assert_eq!(flow.stage(), JoinStage::Redeeming);

        let next = flow.on_reply(Step::Redeem, membership(ME, "reserved"));
        assert!(
            matches!(next, Next::SendAfter { delay_ms: 250, .. }),
            "{next:?}"
        );
        assert_eq!(step(&next), Step::Operation);
        assert_eq!(flow.stage(), JoinStage::Waiting);

        let next = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        assert_eq!(step(&next), Step::ReadCard);
        assert_eq!(sent(&next).url.as_str(), card_path());
        assert_eq!(flow.stage(), JoinStage::Profile);

        let next = flow.on_reply(Step::ReadCard, ok(404, b""));
        let write = sent(&next);
        assert_eq!(write.step, Step::WriteCard);
        assert_eq!(
            write.request,
            StratumRequest::Put {
                body: profile_card(&me()).into_bytes(),
                content_type: PROFILE_CONTENT_TYPE.to_owned(),
                precondition: WritePrecondition::CreateOnly,
            }
        );

        let next = flow.on_reply(Step::WriteCard, ok(201, b""));
        assert_eq!(step(&next), Step::ReadAcl);
        assert_eq!(sent(&next).url.as_str(), format!("{}.acl", card_path()));

        let next = flow.on_reply(Step::ReadAcl, ok(404, b""));
        let acl = sent(&next);
        assert_eq!(acl.step, Step::WriteAcl);
        assert!(matches!(
            &acl.request,
            StratumRequest::Put { body, precondition: WritePrecondition::CreateOnly, .. }
                if *body == profile_acl(&me()).into_bytes()
        ));

        let next = flow.on_reply(Step::WriteAcl, ok(201, b""));
        let confirm = sent(&next);
        assert_eq!(confirm.step, Step::Confirm);
        assert_eq!(
            confirm.request,
            StratumRequest::PostJson {
                body: confirm_body(&notice().node, &OP.parse().expect("valid"))
            }
        );
        assert_eq!(flow.stage(), JoinStage::Confirming);

        let next = flow.on_reply(Step::Confirm, membership(ME, "active"));
        assert_eq!(next, Next::Joined);
        assert_eq!(flow.stage(), JoinStage::Done);
    }

    #[test]
    fn a_provisioned_membership_resumes_without_redeeming() {
        let (mut flow, _) = start(true);
        let next = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        assert_eq!(step(&next), Step::ReadCard);
        // An existing standard card and rules go straight to confirmation.
        let next = flow.on_reply(
            Step::ReadCard,
            card_reply(200, profile_card(&me()).as_bytes()),
        );
        assert_eq!(step(&next), Step::ReadAcl);
        let next = flow.on_reply(Step::ReadAcl, ok(200, profile_acl(&me()).as_bytes()));
        assert_eq!(step(&next), Step::Confirm);
    }

    #[test]
    fn an_active_membership_is_already_joined() {
        let (mut flow, _) = start(true);
        assert_eq!(
            flow.on_reply(Step::Operation, membership(ME, "active")),
            Next::Joined
        );
    }

    #[test]
    fn without_an_invitation_no_membership_is_a_refusal() {
        let (mut flow, _) = start(false);
        let next = flow.on_reply(Step::Operation, refused(403, "forbidden"));
        let (stage, message) = stopped(&next);
        assert_eq!(stage, JoinStage::Refused);
        assert!(message.contains("invitation"), "{message}");
    }

    #[test]
    fn a_lost_redemption_is_never_sent_again() {
        let (mut flow, _) = start(true);
        let next = flow.on_reply(Step::Operation, refused(403, "forbidden"));
        assert_eq!(step(&next), Step::Redeem);
        for failure in [
            Failure::Unreachable,
            Failure::TimedOut,
            Failure::OriginNotAllowed,
        ] {
            let (mut flow, _) = start(true);
            let _ = flow.on_reply(Step::Operation, refused(403, "forbidden"));
            let next = flow.on_reply(Step::Redeem, Err(failure));
            assert_eq!(stopped(&next).0, JoinStage::Lost);
            let next = flow.check_again();
            assert_eq!(step(&next), Step::Operation);
            // The node did not take it: the flow says so and does not redeem.
            let next = flow.on_reply(Step::Operation, refused(403, "forbidden"));
            let (stage, message) = stopped(&next);
            assert_eq!(stage, JoinStage::Refused);
            assert!(message.contains("not used"), "{message}");
        }
        // The node did take it: the join continues from the membership.
        let _ = flow.on_reply(Step::Redeem, Err(Failure::Unreachable));
        let _ = flow.check_again();
        let next = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        assert_eq!(step(&next), Step::ReadCard);
    }

    #[test]
    fn a_refused_redemption_ends_the_flow_with_the_nodes_reason() {
        let (mut flow, _) = start(true);
        let _ = flow.on_reply(Step::Operation, refused(403, "forbidden"));
        let next = flow.on_reply(Step::Redeem, refused(409, "capacity_exhausted"));
        let (stage, message) = stopped(&next);
        assert_eq!(stage, JoinStage::Refused);
        assert!(message.contains("full"), "{message}");
        assert_eq!(flow.check_again(), Next::Ignore);
    }

    #[test]
    fn polling_is_bounded_and_then_waits_for_the_member() {
        let (mut flow, _) = start(true);
        let _ = flow.on_reply(Step::Operation, refused(403, "forbidden"));
        let mut next = flow.on_reply(Step::Redeem, membership(ME, "reserved"));
        let mut delays = Vec::new();
        while let Next::SendAfter { delay_ms, .. } = next {
            delays.push(delay_ms);
            next = flow.on_reply(Step::Operation, membership(ME, "reserved"));
        }
        assert_eq!(delays, POLL_DELAYS_MS);
        assert_eq!(stopped(&next).0, JoinStage::Stalled);
        // A manual check asks once and stops again while still reserved.
        let next = flow.check_again();
        assert!(matches!(next, Next::Send(_)));
        let next = flow.on_reply(Step::Operation, membership(ME, "reserved"));
        assert_eq!(stopped(&next).0, JoinStage::Stalled);
        let next = flow.check_again();
        let next2 = flow.on_reply(sent(&next).step, membership(ME, "provisioned"));
        assert_eq!(step(&next2), Step::ReadCard);
    }

    #[test]
    fn a_busy_node_is_asked_again_after_its_retry_after() {
        let (mut flow, _) = start(true);
        let mut busy = refused(429, "too_many_requests");
        if let Ok(r) = busy.as_mut() {
            r.retry_after = Some("3".into());
        }
        let next = flow.on_reply(Step::Operation, busy.clone());
        assert!(
            matches!(next, Next::SendAfter { delay_ms: 3000, .. }),
            "{next:?}"
        );
        assert_eq!(step(&next), Step::Operation);
        // A wait longer than the bound stops for the member instead.
        if let Ok(r) = busy.as_mut() {
            r.retry_after = Some("120".into());
        }
        let next = flow.on_reply(Step::Operation, busy);
        assert_eq!(stopped(&next).0, JoinStage::Stalled);
    }

    #[test]
    fn a_card_written_meanwhile_is_read_again() {
        let (mut flow, _) = start(true);
        let _ = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        let _ = flow.on_reply(Step::ReadCard, ok(404, b""));
        let next = flow.on_reply(Step::WriteCard, ok(412, b""));
        assert_eq!(step(&next), Step::ReadCard);
        let next = flow.on_reply(
            Step::ReadCard,
            card_reply(200, profile_card(&me()).as_bytes()),
        );
        assert_eq!(step(&next), Step::ReadAcl);
        let _ = flow.on_reply(Step::ReadAcl, ok(404, b""));
        let next = flow.on_reply(Step::WriteAcl, ok(412, b""));
        assert_eq!(step(&next), Step::ReadAcl);
    }

    #[test]
    fn a_lagging_gate_is_retried_a_bounded_number_of_times() {
        let (mut flow, _) = start(true);
        let _ = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        for _ in 0..MAX_CARD_RETRIES {
            let next = flow.on_reply(Step::ReadCard, refused(403, "forbidden"));
            assert!(
                matches!(
                    next,
                    Next::SendAfter {
                        delay_ms: CARD_RETRY_DELAY_MS,
                        ..
                    }
                ),
                "{next:?}"
            );
            assert_eq!(step(&next), Step::ReadCard);
        }
        let next = flow.on_reply(Step::ReadCard, refused(403, "forbidden"));
        assert_eq!(stopped(&next).0, JoinStage::Lost);
    }

    #[test]
    fn a_card_naming_someone_else_is_left_alone() {
        let other = DidNostr::from_hex(OTHER).expect("valid");
        let (mut flow, _) = start(true);
        let _ = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        let next = flow.on_reply(
            Step::ReadCard,
            card_reply(200, profile_card(&other).as_bytes()),
        );
        assert_eq!(
            step(&next),
            Step::Confirm,
            "no write over a card that is not ours"
        );
    }

    /// Drives a join to the card read and returns what the flow does with
    /// `reply`.
    fn after_card_read(reply: Result<Reply, Failure>) -> Step {
        let (mut flow, _) = start(true);
        let _ = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
        step(&flow.on_reply(Step::ReadCard, reply))
    }

    #[test]
    fn a_published_card_naming_the_owner_is_accepted() {
        // The standard card, and a reformatted one the rule still accepts.
        assert_eq!(
            after_card_read(card_reply(200, profile_card(&me()).as_bytes())),
            Step::ReadAcl
        );
        let reformatted = format!(
            "{{\"@context\":{{\"foaf\":\"http://xmlns.com/foaf/0.1/\",\"owl\":\"http://www.w3.org/2002/07/owl#\"}},\"@id\":\"#me\",\"@type\":\"foaf:Person\",\"owl:sameAs\":{{\"@id\":\"did:nostr:{ME}\"}}}}"
        );
        assert_eq!(
            after_card_read(card_reply(200, reformatted.as_bytes())),
            Step::ReadAcl
        );
    }

    #[test]
    fn a_card_naming_someone_else_is_refused_even_if_reformatted() {
        let other = format!(
            "{{\"@context\":{{\"foaf\":\"http://xmlns.com/foaf/0.1/\",\"owl\":\"http://www.w3.org/2002/07/owl#\"}},\"@id\":\"#me\",\"@type\":\"foaf:Person\",\"owl:sameAs\":{{\"@id\":\"did:nostr:{OTHER}\"}}}}"
        );
        assert_eq!(
            after_card_read(card_reply(200, other.as_bytes())),
            Step::Confirm
        );
    }

    fn card_with_subject(subject: &str) -> String {
        format!(
            "{{\"@context\":{{\"foaf\":\"http://xmlns.com/foaf/0.1/\",\"owl\":\"http://www.w3.org/2002/07/owl#\"}},\"@id\":\"{subject}\",\"@type\":\"foaf:Person\",\"owl:sameAs\":{{\"@id\":\"did:nostr:{ME}\"}}}}"
        )
    }

    #[test]
    fn an_absolute_subject_must_be_the_url_the_card_was_read_from() {
        // The WebID of the card at the URL the flow read.
        let webid = profile_webid(ORIGIN, &me());
        assert_eq!(webid, format!("{}#me", card_path()));
        assert_eq!(
            after_card_read(card_reply(200, card_with_subject(&webid).as_bytes())),
            Step::ReadAcl,
            "the card's own WebID"
        );
        // The same card on another host, or another card on this one.
        let elsewhere = card_with_subject("https://evil.example/profile/card.jsonld#me");
        assert_eq!(
            after_card_read(card_reply(200, elsewhere.as_bytes())),
            Step::Confirm
        );
        let sibling = card_with_subject(&format!("{ORIGIN}/pods/{OTHER}/profile/card.jsonld#me"));
        assert_eq!(
            after_card_read(card_reply(200, sibling.as_bytes())),
            Step::Confirm
        );
    }

    #[test]
    fn a_card_with_a_parameter_on_its_type_is_not_published() {
        let body = profile_card(&me());
        for content_type in [
            "application/ld+json; charset=utf-8",
            "application/ld+json;profile=x",
            "text/turtle",
            "application/json",
        ] {
            assert_eq!(
                after_card_read(typed(200, body.as_bytes(), content_type)),
                Step::Confirm,
                "{content_type}"
            );
        }
        // No type at all is not published either.
        assert_eq!(after_card_read(ok(200, body.as_bytes())), Step::Confirm);
    }

    #[test]
    fn the_card_type_is_matched_without_regard_to_case() {
        assert_eq!(
            after_card_read(typed(
                200,
                profile_card(&me()).as_bytes(),
                "Application/LD+JSON"
            )),
            Step::ReadAcl
        );
    }

    #[test]
    fn a_confirmation_that_does_not_confirm_me_active_is_not_trusted() {
        for answer in [
            membership(OTHER, "active"),
            membership(ME, "provisioned"),
            ok(200, b"{}"),
        ] {
            let (mut flow, _) = start(true);
            let _ = flow.on_reply(Step::Operation, membership(ME, "provisioned"));
            let _ = flow.on_reply(
                Step::ReadCard,
                card_reply(200, profile_card(&me()).as_bytes()),
            );
            let _ = flow.on_reply(Step::ReadAcl, ok(200, profile_acl(&me()).as_bytes()));
            let next = flow.on_reply(Step::Confirm, answer);
            assert_eq!(stopped(&next).0, JoinStage::Lost);
            assert_ne!(flow.stage(), JoinStage::Done);
        }
    }

    #[test]
    fn answers_about_someone_else_or_a_suspension_stop_the_flow() {
        let (mut flow, _) = start(true);
        let next = flow.on_reply(Step::Operation, membership(OTHER, "active"));
        assert_eq!(stopped(&next).0, JoinStage::Refused);
        let (mut flow, _) = start(true);
        let next = flow.on_reply(Step::Operation, refused(403, "suspended"));
        let (stage, message) = stopped(&next);
        assert_eq!(stage, JoinStage::Refused);
        assert!(message.contains("suspended"), "{message}");
        let (mut flow, _) = start(true);
        let next = flow.on_reply(Step::Operation, membership(ME, "removed"));
        assert_eq!(stopped(&next).0, JoinStage::Refused);
    }

    #[test]
    fn an_answer_for_another_step_is_ignored() {
        let (mut flow, _) = start(true);
        assert_eq!(
            flow.on_reply(Step::Redeem, membership(ME, "active")),
            Next::Ignore
        );
        assert_eq!(flow.stage(), JoinStage::Checking);
        assert_eq!(flow.check_again(), Next::Ignore);
    }

    #[test]
    fn a_failure_before_anything_was_sent_is_a_lost_step_that_only_reads_again() {
        let (mut flow, _) = start(true);
        let next = flow.on_reply(Step::Operation, Err(Failure::OriginNotAllowed));
        let (stage, message) = stopped(&next);
        assert_eq!(stage, JoinStage::Lost);
        assert!(message.contains("allow this site"), "{message}");
        assert_eq!(step(&flow.check_again()), Step::Operation);
    }

    #[test]
    fn the_nodes_provisioning_error_is_kept_for_display() {
        let (mut flow, _) = start(true);
        let body = serde_json::json!({
            "operation_id": OP, "did": format!("did:nostr:{ME}"), "state": "reserved",
            "pod_url": "", "last_error": "pod server slow",
        });
        let _ = flow.on_reply(Step::Operation, ok(200, body.to_string().as_bytes()));
        assert_eq!(flow.last_error(), Some("pod server slow"));
    }
}
