//! The wire shape of `GET /api/governance/decisions`: one entry per
//! `broker_decisions` row, with the full signed 31403 the row was projected
//! from where the relay kept it.
//!
//! A 31403 is addressable by `(kind, signer, d)` and `d` is the case, so a
//! signer's newer decision on a case replaces their older envelope on the
//! relay, by design. A subscriber that verifies every link of a decision chain
//! itself (VisionClaw does) could then no longer fetch the older decisions.
//! Since 2026-12-21 the relay stores the whole signed event in the decision
//! row (`broker_decisions.signed_event`, relay migration `0021`) when it
//! projects a first-order decision or a supersession, and this route serves it
//! as `signed_event`, a NIP-01 event object (`id`, `pubkey`, `created_at`,
//! `kind`, `tags`, `content`, `sig`). Every link of a chain can then be
//! verified from this response alone: the signature of each `signed_event`,
//! that its id gives the row's `decision_id` (`dec-` and its first 16 hex
//! characters), that its `d` is the row's `case_id`, and that each
//! supersession's `e` tag marked `supersedes` names the previous link's
//! `signed_event.id`.
//!
//! Rows written before that change (or by a relay that has not applied
//! migration `0021`) have no signed event until the relay's one-time backfill
//! fills them from envelopes it still stores: `signed_event` is `null` for
//! them meanwhile.
//!
//! A decision whose envelope a moderator removed for its content (the relay's
//! report "delete" route) keeps a redacted record in its
//! row instead: the fields that bind the envelope (`id`, `pubkey`,
//! `created_at`, `kind`, `tags`, `sig`), `content_sha256`, and `removed`
//! (`by`, `at`, `route`). It is served as `envelope_removed`, and
//! `signed_event` is `null`: the content is served to no one, since no one can
//! see the original any more. A NIP-01 id commits to the content, so that
//! link is no longer verifiable from this response; anyone holding the
//! original can check it against the hash, the id and the signature.
//!
//! Each entry also states the link's standing in `link_status`: `signed` (verify `signed_event`), `removed_by_moderation` (see
//! `removal`: when, by which key, the moderator's signed kind-30914
//! attestation, and the fields that still bind the link) or `unavailable`
//! (no signed copy kept). A consumer must never read a removed link as a
//! link that was never signed: what it does with one is set out in the
//! ADR-2010 note of 2026-12-21 on deliberate removals.
//!
//! An entry also carries `proposal_stale_after` and `signed_after_expiry`
//! (ADR-2013). The relay refuses a decision signed after its proposal expired,
//! but keeps the ones it took before it had that rule; a consumer must not
//! apply one unless its outcome is `reject`. The expiry is that of the request
//! the case holds now, so for a decision that was appealed and whose request
//! was then posted again it is the newer request's.
//!
//! This file has no dependency beyond `serde` and `serde_json`; the relay
//! worker's tests include it by path to check a chain its projection wrote
//! against the response this route would give.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// A case's decisions, newest first. Binds `?1` case id, `?2` limit, `?3`
/// offset.
pub(crate) const DECISIONS_FOR_CASE_SQL: &str = "SELECT d.*, \
       (SELECT c.stale_after FROM broker_cases c WHERE c.id = d.case_id) AS proposal_stale_after \
     FROM broker_decisions d \
     WHERE d.case_id = ?1 ORDER BY d.decided_at DESC LIMIT ?2 OFFSET ?3";

/// All decisions, newest first. Binds `?1` limit, `?2` offset.
pub(crate) const DECISIONS_SQL: &str = "SELECT d.*, \
       (SELECT c.stale_after FROM broker_cases c WHERE c.id = d.case_id) AS proposal_stale_after \
     FROM broker_decisions d ORDER BY d.decided_at DESC LIMIT ?1 OFFSET ?2";

/// One `broker_decisions` row as the decisions route reads it (COM-17 / F5):
/// the outcome and its detail, the `prior_decision_id` provenance link, the F6
/// `superseded_by` marker (the decision that supersedes this row, or `None`
/// when this is the current effective decision), and the signed event.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct DecisionRow {
    pub(crate) decision_id: String,
    pub(crate) case_id: String,
    pub(crate) outcome: String,
    pub(crate) outcome_detail: Option<String>,
    pub(crate) broker_pubkey: String,
    pub(crate) reasoning: String,
    pub(crate) prior_decision_id: Option<String>,
    #[serde(default)]
    pub(crate) superseded_by: Option<String>,
    pub(crate) decided_at: f64,
    /// The full signed 31403 as JSON text, as the relay stored it (`None` for
    /// a row written before migration `0021`).
    #[serde(default)]
    pub(crate) signed_event: Option<String>,
    /// When the proposal the case holds expires (ADR-2013), or `None`.
    #[serde(default)]
    pub(crate) proposal_stale_after: Option<f64>,
}

/// One entry of the response: the row's fields as before, plus
/// `signed_event` as an event object (or `null` when the row has none, or its
/// text does not parse).
pub(crate) fn decision_json(row: &DecisionRow) -> Value {
    let kept = row
        .signed_event
        .as_deref()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .filter(Value::is_object);
    let (signed_event, envelope_removed) = match kept {
        Some(record) if record.get("removed").is_some() => (Value::Null, record),
        Some(event) => (event, Value::Null),
        None => (Value::Null, Value::Null),
    };
    let (link_status, removal) = if !envelope_removed.is_null() {
        (LINK_REMOVED_BY_MODERATION, removal_json(&envelope_removed))
    } else if !signed_event.is_null() {
        (LINK_SIGNED, Value::Null)
    } else {
        (LINK_UNAVAILABLE, Value::Null)
    };
    json!({
        "decision_id": row.decision_id,
        "case_id": row.case_id,
        "outcome": row.outcome,
        "outcome_detail": row.outcome_detail,
        "broker_pubkey": row.broker_pubkey,
        "reasoning": row.reasoning,
        "prior_decision_id": row.prior_decision_id,
        "superseded_by": row.superseded_by,
        "decided_at": row.decided_at,
        "signed_event": signed_event,
        "envelope_removed": envelope_removed,
        "link_status": link_status,
        "removal": removal,
        "proposal_stale_after": row.proposal_stale_after,
        "signed_after_expiry": row.proposal_stale_after.is_some_and(|t| row.decided_at > t),
    })
}

/// `link_status` of a row that serves its full signed event.
pub(crate) const LINK_SIGNED: &str = "signed";
/// `link_status` of a row whose content a moderator removed: `removal` says
/// when, by which key, and carries what still binds the link.
pub(crate) const LINK_REMOVED_BY_MODERATION: &str = "removed_by_moderation";
/// `link_status` of a row with no signed event (written before migration
/// `0021` and not backfilled): the link can only be checked against the relay.
pub(crate) const LINK_UNAVAILABLE: &str = "unavailable";

/// The machine-readable account of a removed link, from
/// the row's redacted record:
///
/// - `removed_at`, `removed_by` (the moderator's hex key, as the relay
///   authenticated it) and `route`;
/// - `attestation`: the moderator's signed kind-30914 moderation action
///   (`["e", <id>]`, `["action", "remove-content"]`), or `null` for a removal
///   recorded before attestations were required; a consumer verifies its
///   signature and that its signer is a moderator it trusts;
/// - `bound`: what still binds the link to its chain: `id`, `kind`, `pubkey`,
///   `created_at`, `tags`, `sig` and `content_sha256`. The id commits to the
///   content, which is gone, so the link itself cannot be verified; anyone
///   holding the original can check it against these.
fn removal_json(record: &Value) -> Value {
    let removed = &record["removed"];
    json!({
        "removed_at": removed.get("at").cloned().unwrap_or(Value::Null),
        "removed_by": removed.get("by").cloned().unwrap_or(Value::Null),
        "route": removed.get("route").cloned().unwrap_or(Value::Null),
        "attestation": removed.get("attestation").cloned().unwrap_or(Value::Null),
        "bound": {
            "id": record.get("id").cloned().unwrap_or(Value::Null),
            "kind": record.get("kind").cloned().unwrap_or(Value::Null),
            "pubkey": record.get("pubkey").cloned().unwrap_or(Value::Null),
            "created_at": record.get("created_at").cloned().unwrap_or(Value::Null),
            "tags": record.get("tags").cloned().unwrap_or(Value::Null),
            "sig": record.get("sig").cloned().unwrap_or(Value::Null),
            "content_sha256": record.get("content_sha256").cloned().unwrap_or(Value::Null),
        },
    })
}

/// The whole response body.
pub(crate) fn decisions_response(rows: &[DecisionRow], limit: u32, offset: u32) -> Value {
    json!({
        "decisions": rows.iter().map(decision_json).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(signed_event: Option<&str>) -> DecisionRow {
        DecisionRow {
            decision_id: "dec-0123456789abcdef".into(),
            case_id: "vc-elev-x".into(),
            outcome: "approve".into(),
            outcome_detail: None,
            broker_pubkey: "b".repeat(64),
            reasoning: "r".into(),
            prior_decision_id: None,
            superseded_by: None,
            decided_at: 100.0,
            signed_event: signed_event.map(str::to_string),
            proposal_stale_after: None,
        }
    }

    #[test]
    fn a_decision_signed_after_its_proposal_expired_says_so() {
        for (stale_after, late) in [(None, false), (Some(100.0), false), (Some(99.0), true)] {
            let mut r = row(None);
            r.proposal_stale_after = stale_after;
            assert_eq!(decision_json(&r)["signed_after_expiry"], late);
        }
    }

    #[test]
    fn a_row_without_a_signed_event_serves_null_and_keeps_every_other_field() {
        let v = decision_json(&row(None));
        assert_eq!(v["signed_event"], Value::Null);
        for key in [
            "decision_id",
            "case_id",
            "outcome",
            "outcome_detail",
            "broker_pubkey",
            "reasoning",
            "prior_decision_id",
            "superseded_by",
            "decided_at",
        ] {
            assert!(v.get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn a_signed_event_is_served_as_an_object_and_junk_as_null() {
        let v = decision_json(&row(Some(r#"{"id":"x","sig":"y"}"#)));
        assert_eq!(v["signed_event"]["id"], "x");
        assert_eq!(
            decision_json(&row(Some("not json")))["signed_event"],
            Value::Null
        );
        assert_eq!(
            decision_json(&row(Some("[1]")))["signed_event"],
            Value::Null
        );
    }

    /// A decision a moderator removed for its content serves no
    /// content: `signed_event` is null and the redacted record is served as
    /// `envelope_removed`; the row's reasoning was cleared by the relay.
    #[test]
    fn a_redacted_envelope_serves_no_content() {
        let record = r#"{"id":"x","pubkey":"p","created_at":1,"kind":31403,"tags":[],"sig":"s","content_sha256":"ab","removed":{"by":"admin","at":5,"route":"report-delete"}}"#;
        let v = decision_json(&row(Some(record)));
        assert_eq!(v["signed_event"], Value::Null);
        assert_eq!(v["envelope_removed"]["removed"]["by"], "admin");
        assert!(v["envelope_removed"].get("content").is_none());
        let v = decision_json(&row(Some(r#"{"id":"x","content":"c","sig":"y"}"#)));
        assert_eq!(v["envelope_removed"], Value::Null);
        assert_eq!(v["signed_event"]["content"], "c");
    }

    /// A removed link is stated in its own machine-readable fields,
    /// distinct from a row that never had a signed copy.
    #[test]
    fn a_removed_link_is_unambiguous_and_machine_readable() {
        let attestation = json!({"id":"a1","pubkey":"m","created_at":5,"kind":30914,
            "tags":[["d","remove-content:x"],["e","x"],["p","p"],["action","remove-content"]],
            "content":"unlawful","sig":"s2"});
        let record = json!({"id":"x","pubkey":"p","created_at":1,"kind":31403,
            "tags":[["d","c"]],"sig":"s","content_sha256":"ab",
            "removed":{"by":"m","at":5,"route":"report-delete","attestation":attestation}})
        .to_string();
        let v = decision_json(&row(Some(&record)));
        assert_eq!(v["link_status"], LINK_REMOVED_BY_MODERATION);
        assert_eq!(v["signed_event"], Value::Null);
        assert_eq!(v["removal"]["removed_at"], 5);
        assert_eq!(v["removal"]["removed_by"], "m");
        assert_eq!(v["removal"]["route"], "report-delete");
        assert_eq!(v["removal"]["attestation"]["kind"], 30914);
        for key in [
            "id",
            "kind",
            "pubkey",
            "created_at",
            "tags",
            "sig",
            "content_sha256",
        ] {
            assert!(!v["removal"]["bound"][key].is_null(), "{key}");
        }
        // A record from before attestations: attestation null, still removed.
        let legacy = r#"{"id":"x","pubkey":"p","created_at":1,"kind":31403,"tags":[],"sig":"s","content_sha256":"ab","removed":{"by":"admin","at":5,"route":"report-delete"}}"#;
        let v = decision_json(&row(Some(legacy)));
        assert_eq!(v["link_status"], LINK_REMOVED_BY_MODERATION);
        assert_eq!(v["removal"]["attestation"], Value::Null);
        // Neighbours: a signed link, and a row with no copy at all.
        let v = decision_json(&row(Some(r#"{"id":"x","content":"c","sig":"y"}"#)));
        assert_eq!(
            (v["link_status"].as_str(), &v["removal"]),
            (Some(LINK_SIGNED), &Value::Null)
        );
        let v = decision_json(&row(None));
        assert_eq!(v["link_status"], LINK_UNAVAILABLE);
    }

    #[test]
    fn rows_deserialise_without_the_new_column() {
        let v = json!({
            "decision_id": "d", "case_id": "c", "outcome": "approve",
            "outcome_detail": null, "broker_pubkey": "p", "reasoning": "",
            "prior_decision_id": null, "decided_at": 1.0,
        });
        let r: DecisionRow = serde_json::from_value(v).unwrap();
        assert_eq!(r.signed_event, None);
        assert_eq!(r.superseded_by, None);
    }
}
