//! Whether the signed-in member holds a membership on the node.
//!
//! The routine check is a signed `GET` of the member's own pod root. It draws
//! from the gate's per-member pod bucket, and the gate decides it on the
//! directory before the signature is verified: 2xx for an `active` member or
//! a `provisioned` owner on their own pod, 403 `suspended`, and 403
//! `forbidden` for anyone else. A redeemed but still `reserved` key is not in
//! the gate's directory, so it gets the same 403 `forbidden` as a key with no
//! membership; only `GET /api/v1/admission/operation` tells the two apart.
//! That route's rate bucket is node-wide, so it is asked only after such a
//! 403, during a join, or when the member asks.

use stratum_node_core::MemberState;

use super::admission::Operation;
use super::reply::{Failure, Reply};

/// What the private storage card shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Membership {
    /// The pod is open to this key.
    Member,
    /// The membership exists but joining is unfinished (`reserved` or
    /// `provisioned`): offer "Finish joining".
    Unfinished,
    /// This key holds no membership: show how to join.
    NotMember,
    /// The operator has suspended the membership.
    Suspended,
    /// The node could not be asked, or refused the asking; the text says why.
    Trouble(String),
}

/// What the pod-root probe settles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The probe decides the state.
    Decided(Membership),
    /// 403 `forbidden`: no membership, or one redeemed but still `reserved`.
    /// Ask `GET /api/v1/admission/operation` to tell them apart.
    AskOperation,
}

/// Reads the answer to the signed `GET` of the member's own pod root.
pub fn from_pod_probe(result: &Result<Reply, Failure>) -> Probe {
    let reply = match result {
        Ok(reply) => reply,
        Err(failure) => return Probe::Decided(Membership::Trouble(failure.describe())),
    };
    if reply.is_success() {
        return Probe::Decided(Membership::Member);
    }
    let refusal = reply.refusal();
    match reply.status {
        403 if refusal.is("suspended") => Probe::Decided(Membership::Suspended),
        403 => Probe::AskOperation,
        // A member's own pod root never answers 404 at the gate.
        _ => Probe::Decided(Membership::Trouble(refusal.describe())),
    }
}

/// Reads the answer to `GET /api/v1/admission/operation`, after
/// [`check_operation`](super::admission::check_operation) has accepted it.
pub fn from_operation(operation: &Operation) -> Membership {
    match operation.state {
        MemberState::Active => Membership::Member,
        MemberState::Reserved | MemberState::Provisioned => Membership::Unfinished,
        MemberState::Suspended => Membership::Suspended,
        // An ended membership is no membership: the key may hold a new
        // invitation.
        _ => Membership::NotMember,
    }
}

/// Reads a refusal of `GET /api/v1/admission/operation`.
pub fn from_operation_refusal(reply: &Reply) -> Membership {
    let refusal = reply.refusal();
    if refusal.is("suspended") {
        Membership::Suspended
    } else if matches!(reply.status, 403 | 404) {
        Membership::NotMember
    } else {
        Membership::Trouble(refusal.describe())
    }
}

#[cfg(test)]
mod tests {
    use stratum_node_core::DidNostr;

    use super::*;

    fn reply(status: u16, code: Option<&str>) -> Result<Reply, Failure> {
        Ok(Reply {
            status,
            body: code
                .map(|c| serde_json::json!({"error": {"code": c, "message": "m"}}).to_string())
                .unwrap_or_default()
                .into_bytes(),
            ..Reply::default()
        })
    }

    #[test]
    fn the_pod_probe_maps_every_gate_answer() {
        assert_eq!(
            from_pod_probe(&reply(200, None)),
            Probe::Decided(Membership::Member)
        );
        assert_eq!(
            from_pod_probe(&reply(403, Some("suspended"))),
            Probe::Decided(Membership::Suspended)
        );
        // No membership, or redeemed and still reserved: the gate answers
        // both alike, so only the operation route can tell.
        assert_eq!(
            from_pod_probe(&reply(403, Some("forbidden"))),
            Probe::AskOperation
        );
        assert!(matches!(
            from_pod_probe(&reply(404, Some("not_found"))),
            Probe::Decided(Membership::Trouble(_))
        ));
        for (status, code, needle) in [
            (401, "unauthorized", "clock"),
            (429, "rate_limited", "busy"),
            (503, "gate_unavailable", "temporarily unavailable"),
        ] {
            match from_pod_probe(&reply(status, Some(code))) {
                Probe::Decided(Membership::Trouble(text)) => {
                    assert!(text.contains(needle), "{code}: {text}")
                }
                other => panic!("{code}: {other:?}"),
            }
        }
    }

    #[test]
    fn transport_failures_are_a_clear_state_not_a_wait() {
        for failure in [
            Failure::Unreachable,
            Failure::OriginNotAllowed,
            Failure::TimedOut,
        ] {
            assert_eq!(
                from_pod_probe(&Err(failure.clone())),
                Probe::Decided(Membership::Trouble(failure.describe()))
            );
        }
    }

    #[test]
    fn the_operation_tells_unfinished_from_active() {
        let did =
            DidNostr::from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .expect("valid");
        let op = |state| Operation {
            operation_id: None,
            did,
            state,
            pod_url: String::new(),
            last_error: None,
        };
        assert_eq!(from_operation(&op(MemberState::Active)), Membership::Member);
        assert_eq!(
            from_operation(&op(MemberState::Provisioned)),
            Membership::Unfinished
        );
        assert_eq!(
            from_operation(&op(MemberState::Reserved)),
            Membership::Unfinished
        );
        assert_eq!(
            from_operation(&op(MemberState::Suspended)),
            Membership::Suspended
        );
        assert_eq!(
            from_operation(&op(MemberState::Removed)),
            Membership::NotMember
        );
        assert_eq!(
            from_operation(&op(MemberState::Cancelled)),
            Membership::NotMember
        );

        let refused = |status, code| Reply {
            status,
            body: serde_json::json!({"error": {"code": code, "message": ""}})
                .to_string()
                .into_bytes(),
            ..Reply::default()
        };
        assert_eq!(
            from_operation_refusal(&refused(403, "forbidden")),
            Membership::NotMember
        );
        assert_eq!(
            from_operation_refusal(&refused(403, "suspended")),
            Membership::Suspended
        );
        assert!(matches!(
            from_operation_refusal(&refused(429, "rate_limited")),
            Membership::Trouble(_)
        ));
    }
}
