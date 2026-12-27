//! Moderation event kinds for forum operation (parameterized-replaceable).
//!
//! Implements five custom kinds used by the admin CLI + auth-worker + relay:
//!
//! | Event             | Kind   | `d` tag                       |
//! |-------------------|--------|-------------------------------|
//! | Ban               | 30910  | banned pubkey (hex)           |
//! | Mute              | 30911  | muted pubkey (hex)            |
//! | Warning           | 30912  | warned pubkey + ":" + ts      |
//! | Report            | 30913  | reported event id             |
//! | ModerationAction  | 30914  | action uuid (audit log)       |
//!
//! All five are **parameterized-replaceable** per NIP-33 (30000-39999 range),
//! so the latest event per `(kind, pubkey, d-tag)` is the authoritative one.
//!
//! These events are signed by an admin pubkey. The relay + auth-worker are
//! expected to reject publication from non-admin signers; this module
//! provides a pure-function validator to support that check.

use crate::event::{verify_event_strict, NostrEvent, UnsignedEvent};
use std::collections::HashSet;
use thiserror::Error;

// ── Kind constants ────────────────────────────────────────────────────────

/// Permanent ban on a pubkey. `d` tag = banned pubkey (hex, 64 chars).
pub const KIND_BAN: u64 = 30910;

/// Temporary mute on a pubkey. `d` tag = muted pubkey. Add `expiration` tag
/// (NIP-40 standard) with a unix-seconds value to bound the mute; absence = indefinite.
pub const KIND_MUTE: u64 = 30911;

/// Formal warning to a pubkey. `d` tag = `<pubkey>:<created_at_secs>`
/// (the timestamp suffix makes each warning independent rather than replacing
/// the previous one, giving the member an audit trail).
pub const KIND_WARNING: u64 = 30912;

/// User-submitted report against an event. `d` tag = reported event id.
pub const KIND_REPORT: u64 = 30913;

/// Freeform audit log entry. `d` tag = action uuid (e.g. nanoid/ulid).
pub const KIND_MODERATION_ACTION: u64 = 30914;

/// Lifts a ban issued via kind-30910. `d` tag = `{admin_pubkey}:{target_pubkey}`.
/// A target pubkey is NOT banned if a 30915 event exists with the same admin:target d-tag.
pub const KIND_UNBAN: u64 = 30915;

/// Lifts a mute issued via kind-30911. `d` tag = `{admin_pubkey}:{target_pubkey}`.
/// A target pubkey is NOT muted if a 30916 event exists with the same admin:target d-tag.
pub const KIND_UNMUTE: u64 = 30916;

/// Standard Nostr report event kind (NIP-56). Stored as regular events by the relay.
pub const KIND_REPORT_NIP56: u64 = 1984;

/// The relay's refusal of an event whose author or sender is banned or muted.
/// It is final: sending the event again changes nothing.
pub const BANNED_OR_MUTED_REFUSAL: &str = "blocked: a banned or muted member cannot publish this";

/// Whether a relay's `OK` message is [`BANNED_OR_MUTED_REFUSAL`], so that a
/// client neither retries nor reports a fault.
///
/// ```
/// use nostr_bbs_core::{is_banned_or_muted_refusal, BANNED_OR_MUTED_REFUSAL};
/// assert!(is_banned_or_muted_refusal(BANNED_OR_MUTED_REFUSAL));
/// assert!(!is_banned_or_muted_refusal("blocked: pubkey not whitelisted"));
/// ```
pub fn is_banned_or_muted_refusal(message: &str) -> bool {
    message == BANNED_OR_MUTED_REFUSAL
}

/// All moderation kinds, handy for bulk checks.
pub const MOD_KINDS: &[u64] = &[
    KIND_BAN,
    KIND_MUTE,
    KIND_WARNING,
    KIND_REPORT,
    KIND_MODERATION_ACTION,
    KIND_UNBAN,
    KIND_UNMUTE,
];

/// Kinds that MUST be signed by an admin to be accepted.
pub const ADMIN_ONLY_MOD_KINDS: &[u64] = &[
    KIND_BAN,
    KIND_MUTE,
    KIND_WARNING,
    KIND_MODERATION_ACTION,
    KIND_UNBAN,
    KIND_UNMUTE,
];

// ── Errors ────────────────────────────────────────────────────────────────

/// Reasons a moderation event can fail validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ModerationEventError {
    /// The event kind is not one of the known moderation kinds.
    #[error("kind {0} is not a moderation event kind")]
    UnknownKind(u64),

    /// The `d` tag required by parameterized-replaceable semantics is missing.
    #[error("missing `d` tag")]
    MissingDTag,

    /// The `d` tag is present but empty.
    #[error("`d` tag is empty")]
    EmptyDTag,

    /// The `d` tag doesn't match the expected shape for this kind.
    #[error("invalid `d` tag for kind {kind}: {reason}")]
    InvalidDTag {
        /// The kind being validated.
        kind: u64,
        /// Why the d-tag is invalid.
        reason: &'static str,
    },

    /// The event signer is not in the admin set for an admin-only kind.
    #[error("signer {pubkey} is not an admin")]
    NotAdmin {
        /// The offending signer pubkey.
        pubkey: String,
    },

    /// Report events must reference a target pubkey via `p` tag.
    #[error("report missing `p` (target pubkey) tag")]
    ReportMissingP,

    /// Report events must reference a target event id via `e` tag.
    #[error("report missing `e` (target event id) tag")]
    ReportMissingE,

    /// A mute with `expiration` must carry a parseable unix-seconds value.
    #[error("invalid `expiration` tag: {0}")]
    InvalidExpires(String),

    /// The event's id or Schnorr signature failed verification. The admin
    /// authorisation below trusts `event.pubkey`, so an unverified event lets
    /// an attacker set `pubkey` to an admin's key and forge admin-only actions.
    #[error("event verification failed: {0}")]
    InvalidSignature(String),
}

// ── Tag helpers ───────────────────────────────────────────────────────────

/// Return the first value of the single-letter tag `name`, if present.
fn first_tag_value<'a>(event: &'a NostrEvent, name: &str) -> Option<&'a str> {
    event
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == name)
        .map(|t| t[1].as_str())
}

/// Is `s` a lowercase 64-char hex string? Matches Nostr pubkey / event-id shape.
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ── Public API: validation ────────────────────────────────────────────────

/// Validate that `event` is a well-formed moderation event of a known kind.
///
/// `admin_set` is the set of hex pubkeys authorised to sign
/// admin-only moderation kinds. Reports (kind 30913) bypass this check
/// because they can be filed by any member.
pub fn validate_moderation_event(
    event: &NostrEvent,
    admin_set: &HashSet<String>,
) -> Result<(), ModerationEventError> {
    // Verify the event's id + Schnorr signature before trusting `event.pubkey`
    // for the admin authorisation check below. Without this, an attacker can
    // set `pubkey` to an admin's key and forge admin-only moderation actions.
    verify_event_strict(event)
        .map_err(|e| ModerationEventError::InvalidSignature(e.to_string()))?;

    if !MOD_KINDS.contains(&event.kind) {
        return Err(ModerationEventError::UnknownKind(event.kind));
    }

    // All moderation kinds are parameterized-replaceable: require a non-empty `d` tag.
    let d =
        crate::governance::extract_d_tag(&event.tags).ok_or(ModerationEventError::MissingDTag)?;
    if d.is_empty() {
        return Err(ModerationEventError::EmptyDTag);
    }

    match event.kind {
        KIND_BAN | KIND_MUTE | KIND_UNBAN | KIND_UNMUTE => {
            // d-tag is `{admin_pubkey}:{target_pubkey}` — split and validate both parts.
            let (admin_part, target_part) =
                d.split_once(':').ok_or(ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "expected `{admin_pubkey}:{target_pubkey}`",
                })?;
            if !is_hex64(admin_part) {
                return Err(ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "admin portion of d-tag must be 64-char hex pubkey",
                });
            }
            if !is_hex64(target_part) {
                return Err(ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "target portion of d-tag must be 64-char hex pubkey",
                });
            }
            // P1-5: bind the admin namespace to the signer. The d-tag's admin
            // half must equal the event's pubkey, else admin A could overwrite
            // admin B's replaceable ban/unban/mute/unmute slot. Compare
            // case-normalised (lowercase) consistent with the hex64 shape.
            if !admin_part.eq_ignore_ascii_case(&event.pubkey) {
                return Err(ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "d-tag admin namespace must match the signing pubkey",
                });
            }
            if event.kind == KIND_MUTE {
                if let Some(exp) = first_tag_value(event, "expiration") {
                    exp.parse::<u64>()
                        .map_err(|e| ModerationEventError::InvalidExpires(e.to_string()))?;
                }
            }
        }
        KIND_WARNING => {
            // d-tag is `<pubkey>:<ts>` — split and validate
            let (pk, ts) = d.split_once(':').ok_or(ModerationEventError::InvalidDTag {
                kind: event.kind,
                reason: "expected `<pubkey>:<timestamp>`",
            })?;
            if !is_hex64(pk) {
                return Err(ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "warning d-tag pubkey must be 64-char hex",
                });
            }
            ts.parse::<u64>()
                .map_err(|_| ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "warning d-tag timestamp must be unix-seconds u64",
                })?;
        }
        KIND_REPORT => {
            // d-tag is the reported event id
            if !is_hex64(d) {
                return Err(ModerationEventError::InvalidDTag {
                    kind: event.kind,
                    reason: "report d-tag must be 64-char hex event id",
                });
            }
            // Report must also carry p (target pubkey) and e (target event).
            if first_tag_value(event, "p").is_none() {
                return Err(ModerationEventError::ReportMissingP);
            }
            if first_tag_value(event, "e").is_none() {
                return Err(ModerationEventError::ReportMissingE);
            }
        }
        KIND_MODERATION_ACTION => {
            // d-tag is the action uuid — any non-empty string acceptable
        }
        _ => {
            // All MOD_KINDS are handled above; this branch is unreachable
            // but we use a return rather than unreachable!() for safety.
            return Err(ModerationEventError::UnknownKind(event.kind));
        }
    }

    if ADMIN_ONLY_MOD_KINDS.contains(&event.kind) && !admin_set.contains(&event.pubkey) {
        return Err(ModerationEventError::NotAdmin {
            pubkey: event.pubkey.clone(),
        });
    }

    Ok(())
}

/// Read the `expiration` tag (NIP-40) as a unix-seconds value, if present.
///
/// Returns `Ok(None)` when the tag is absent, `Ok(Some(ts))` when it parses,
/// and `Err(...)` when the tag is present but malformed.
pub fn mute_expires_at(event: &NostrEvent) -> Result<Option<u64>, ModerationEventError> {
    match first_tag_value(event, "expiration") {
        None => Ok(None),
        Some(v) => v
            .parse::<u64>()
            .map(Some)
            .map_err(|e| ModerationEventError::InvalidExpires(e.to_string())),
    }
}

// ── Removal attestations ───────────────────────────────

/// The `action` tag value of a [`KIND_MODERATION_ACTION`] that attests a
/// moderator's removal of one event's content.
pub const REMOVAL_ACTION: &str = "remove-content";

/// How far a removal attestation's `created_at` may be from the relay's clock
/// when it is presented, in seconds.
pub const REMOVAL_ATTESTATION_MAX_SKEW_SECS: u64 = 600;

/// The attestation's id or signature does not verify.
pub const REMOVAL_ATTESTATION_UNVERIFIED: &str = "invalid: removal_attestation_unverified";
/// The attestation is not a kind-30914 moderation action with
/// `["action", "remove-content"]`.
pub const REMOVAL_ATTESTATION_NOT_A_REMOVAL: &str = "invalid: removal_attestation_not_a_removal";
/// The attestation is signed by another key than the moderator's who asks.
pub const REMOVAL_ATTESTATION_WRONG_SIGNER: &str = "invalid: removal_attestation_wrong_signer";
/// The attestation's `e` tag does not name the event being removed.
pub const REMOVAL_ATTESTATION_WRONG_TARGET: &str = "invalid: removal_attestation_wrong_target";
/// The attestation's `created_at` is more than
/// [`REMOVAL_ATTESTATION_MAX_SKEW_SECS`] from now.
pub const REMOVAL_ATTESTATION_STALE: &str = "invalid: removal_attestation_stale";
/// A removal of a governance decision came with no attestation.
pub const REMOVAL_ATTESTATION_MISSING: &str = "invalid: removal_attestation_missing";

/// Build the unsigned kind-30914 moderation action by which a moderator
/// attests that they removed the content of event `target_event_id` (written
/// by `target_author`). The caller signs it with the moderator's own key.
///
/// The `d` tag is `remove-content:<event id>`, so one moderator's attestation
/// of one removal is one address; `e` names the event, `p` its author, and
/// `action` is [`REMOVAL_ACTION`]. `content` is the moderator's reason (it may
/// be empty). A relay keeps the signed attestation in the removal record it
/// serves in place of the content, so a consumer can verify who removed it
/// even though the removed event itself can no longer be verified.
///
/// ```
/// use nostr_bbs_core::moderation_events::{build_removal_attestation, KIND_MODERATION_ACTION};
/// let target = "ab".repeat(32);
/// let att = build_removal_attestation(&"cd".repeat(32), &target, &"ef".repeat(32), "unlawful", 1);
/// assert_eq!(att.kind, KIND_MODERATION_ACTION);
/// assert!(att.tags.contains(&vec!["e".to_string(), target.clone()]));
/// ```
pub fn build_removal_attestation(
    moderator_pubkey: &str,
    target_event_id: &str,
    target_author: &str,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    UnsignedEvent {
        pubkey: moderator_pubkey.to_string(),
        created_at,
        kind: KIND_MODERATION_ACTION,
        tags: vec![
            vec![
                "d".to_string(),
                format!("{REMOVAL_ACTION}:{target_event_id}"),
            ],
            vec!["e".to_string(), target_event_id.to_string()],
            vec!["p".to_string(), target_author.to_string()],
            vec!["action".to_string(), REMOVAL_ACTION.to_string()],
        ],
        content: reason.to_string(),
    }
}

/// Why `attestation` does not attest that `moderator` removed the content of
/// `target_event_id` now (`None` when it does). In this order: the id and
/// signature verify; it is a kind-30914 with `["action", "remove-content"]`;
/// its signer is `moderator`; its first `e` tag is `target_event_id`; its
/// `created_at` is within [`REMOVAL_ATTESTATION_MAX_SKEW_SECS`] of `now`.
pub fn removal_attestation_refusal(
    attestation: &NostrEvent,
    moderator: &str,
    target_event_id: &str,
    now: u64,
) -> Option<&'static str> {
    if verify_event_strict(attestation).is_err() {
        return Some(REMOVAL_ATTESTATION_UNVERIFIED);
    }
    if attestation.kind != KIND_MODERATION_ACTION
        || first_tag_value(attestation, "action") != Some(REMOVAL_ACTION)
    {
        return Some(REMOVAL_ATTESTATION_NOT_A_REMOVAL);
    }
    if attestation.pubkey != moderator {
        return Some(REMOVAL_ATTESTATION_WRONG_SIGNER);
    }
    if first_tag_value(attestation, "e") != Some(target_event_id) {
        return Some(REMOVAL_ATTESTATION_WRONG_TARGET);
    }
    if attestation.created_at.abs_diff(now) > REMOVAL_ATTESTATION_MAX_SKEW_SECS {
        return Some(REMOVAL_ATTESTATION_STALE);
    }
    None
}

/// The refusal a relay sends for a kind-31403 whose content a moderator has
/// removed: the relay's decision record for it carries a removal record.
pub const DECISION_REMOVED_BY_MODERATION: &str = "blocked: decision_removed_by_moderation";

/// Why a relay refuses to store `event` again, given `record`, the text the
/// relay keeps for the decision `event` projected (its decision row's copy of
/// the signed event, or the redacted record that replaced it): `None` when it
/// does not refuse.
///
/// It refuses ([`DECISION_REMOVED_BY_MODERATION`]) a kind-31403 when `record`
/// is a JSON object whose `id` is the event's own id and which carries a
/// `removed` object, the removal record a moderator's removal leaves. That
/// record outlives every tombstone (a database reset empties those), so
/// anyone who still holds the original signed event cannot have it stored and
/// served again once a moderator has removed it. A record of another event,
/// a record that still holds the full event, or no record at all refuses
/// nothing; any other kind is never refused by this rule.
///
/// ```
/// use nostr_bbs_core::event::NostrEvent;
/// use nostr_bbs_core::moderation_events::{
///     removed_decision_refusal, DECISION_REMOVED_BY_MODERATION,
/// };
/// let decision = NostrEvent {
///     id: "ab".repeat(32),
///     pubkey: "cd".repeat(32),
///     created_at: 1,
///     kind: 31403,
///     tags: vec![vec!["d".into(), "case-1".into()]],
///     content: "{}".into(),
///     sig: "00".repeat(64),
/// };
/// let removed = format!(
///     r#"{{"id":"{}","removed":{{"by":"{}","at":2}}}}"#,
///     decision.id,
///     "ef".repeat(32)
/// );
/// assert_eq!(
///     removed_decision_refusal(&decision, Some(&removed)),
///     Some(DECISION_REMOVED_BY_MODERATION)
/// );
/// assert_eq!(removed_decision_refusal(&decision, None), None);
/// ```
pub fn removed_decision_refusal(event: &NostrEvent, record: Option<&str>) -> Option<&'static str> {
    if event.kind != crate::governance::KIND_ACTION_RESPONSE {
        return None;
    }
    let record: serde_json::Value = serde_json::from_str(record?).ok()?;
    let names_event = record.get("id").and_then(serde_json::Value::as_str) == Some(&event.id);
    let removed = record
        .get("removed")
        .is_some_and(serde_json::Value::is_object);
    (names_event && removed).then_some(DECISION_REMOVED_BY_MODERATION)
}

// ── Public API: unsigned event builders ───────────────────────────────────

/// Build an unsigned Ban event. Caller must sign with an admin key.
///
/// The `d` tag is `{admin_pubkey}:{target_pubkey}` so that two different
/// admins banning the same user produce independent replaceable events that
/// don't overwrite each other.
pub fn build_ban(
    admin_pubkey: &str,
    target_pubkey: &str,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    let d_tag = format!("{admin_pubkey}:{target_pubkey}");
    UnsignedEvent {
        pubkey: admin_pubkey.to_string(),
        created_at,
        kind: KIND_BAN,
        tags: vec![
            vec!["d".to_string(), d_tag],
            vec!["p".to_string(), target_pubkey.to_string()],
        ],
        content: reason.to_string(),
    }
}

/// Build an unsigned Unban event. Caller must sign with the same admin key
/// that issued the original ban (same `{admin}:{target}` d-tag pair).
pub fn build_unban(
    admin_pubkey: &str,
    target_pubkey: &str,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    let d_tag = format!("{admin_pubkey}:{target_pubkey}");
    UnsignedEvent {
        pubkey: admin_pubkey.to_string(),
        created_at,
        kind: KIND_UNBAN,
        tags: vec![
            vec!["d".to_string(), d_tag],
            vec!["p".to_string(), target_pubkey.to_string()],
        ],
        content: reason.to_string(),
    }
}

/// Build an unsigned Mute event. `expires_at` is unix-seconds; pass 0 for
/// an indefinite mute (the `expiration` tag is then omitted).
///
/// The `d` tag is `{admin_pubkey}:{target_pubkey}` (same scheme as ban).
pub fn build_mute(
    admin_pubkey: &str,
    target_pubkey: &str,
    expires_at: u64,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    let d_tag = format!("{admin_pubkey}:{target_pubkey}");
    let mut tags = vec![
        vec!["d".to_string(), d_tag],
        vec!["p".to_string(), target_pubkey.to_string()],
    ];
    if expires_at > 0 {
        tags.push(vec!["expiration".to_string(), expires_at.to_string()]);
    }
    UnsignedEvent {
        pubkey: admin_pubkey.to_string(),
        created_at,
        kind: KIND_MUTE,
        tags,
        content: reason.to_string(),
    }
}

/// Build an unsigned Unmute event. Same `{admin}:{target}` d-tag as the mute.
pub fn build_unmute(
    admin_pubkey: &str,
    target_pubkey: &str,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    let d_tag = format!("{admin_pubkey}:{target_pubkey}");
    UnsignedEvent {
        pubkey: admin_pubkey.to_string(),
        created_at,
        kind: KIND_UNMUTE,
        tags: vec![
            vec!["d".to_string(), d_tag],
            vec!["p".to_string(), target_pubkey.to_string()],
        ],
        content: reason.to_string(),
    }
}

/// Build an unsigned Warning event. The `d` tag is `<pubkey>:<created_at>`
/// so each warning is a distinct replaceable event rather than overwriting
/// the previous one.
pub fn build_warning(
    admin_pubkey: &str,
    target_pubkey: &str,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    let d_tag = format!("{target_pubkey}:{created_at}");
    UnsignedEvent {
        pubkey: admin_pubkey.to_string(),
        created_at,
        kind: KIND_WARNING,
        tags: vec![
            vec!["d".to_string(), d_tag],
            vec!["p".to_string(), target_pubkey.to_string()],
        ],
        content: reason.to_string(),
    }
}

/// Build an unsigned Report event. `reporter_pubkey` is filed by any member,
/// not just admins.
pub fn build_report(
    reporter_pubkey: &str,
    reported_event_id: &str,
    reported_pubkey: &str,
    reason: &str,
    created_at: u64,
) -> UnsignedEvent {
    UnsignedEvent {
        pubkey: reporter_pubkey.to_string(),
        created_at,
        kind: KIND_REPORT,
        tags: vec![
            vec!["d".to_string(), reported_event_id.to_string()],
            vec!["e".to_string(), reported_event_id.to_string()],
            vec!["p".to_string(), reported_pubkey.to_string()],
        ],
        content: reason.to_string(),
    }
}

/// Build an unsigned ModerationAction audit-log event.
pub fn build_moderation_action(
    admin_pubkey: &str,
    action_id: &str,
    action: &str,
    target_pubkey: Option<&str>,
    created_at: u64,
    summary: &str,
) -> UnsignedEvent {
    let mut tags = vec![
        vec!["d".to_string(), action_id.to_string()],
        vec!["action".to_string(), action.to_string()],
    ];
    if let Some(pk) = target_pubkey {
        tags.push(vec!["p".to_string(), pk.to_string()]);
    }
    UnsignedEvent {
        pubkey: admin_pubkey.to_string(),
        created_at,
        kind: KIND_MODERATION_ACTION,
        tags,
        content: summary.to_string(),
    }
}

/// Convenience: inspect an unsigned event's d-tag (e.g. for building logging
/// output before signing).
pub fn d_tag_of(event: &UnsignedEvent) -> Option<&str> {
    crate::governance::extract_d_tag(&event.tags)
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::sign_event_deterministic;
    use k256::schnorr::SigningKey;

    fn admin_key() -> SigningKey {
        SigningKey::from_bytes((&[0x02u8; 32]).into()).unwrap()
    }

    fn admin_pk_hex() -> String {
        hex::encode(admin_key().verifying_key().to_bytes())
    }

    fn admin_set() -> HashSet<String> {
        let mut s = HashSet::new();
        s.insert(admin_pk_hex());
        s
    }

    fn target_pk() -> String {
        "ff".repeat(32)
    }

    fn sign(unsigned: UnsignedEvent) -> NostrEvent {
        sign_event_deterministic(unsigned, &admin_key()).unwrap()
    }

    // ---- basic builder + validate happy paths ----

    #[test]
    fn ban_builds_and_validates() {
        let u = build_ban(&admin_pk_hex(), &target_pk(), "spam", 1_700_000_000);
        let signed = sign(u);
        assert_eq!(signed.kind, KIND_BAN);
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }

    #[test]
    fn mute_with_expiry_validates() {
        let u = build_mute(
            &admin_pk_hex(),
            &target_pk(),
            1_700_003_600,
            "cool down",
            1_700_000_000,
        );
        let signed = sign(u);
        assert_eq!(mute_expires_at(&signed).unwrap(), Some(1_700_003_600));
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }

    #[test]
    fn mute_without_expiry_validates() {
        let u = build_mute(&admin_pk_hex(), &target_pk(), 0, "indef", 1_700_000_000);
        let signed = sign(u);
        assert_eq!(mute_expires_at(&signed).unwrap(), None);
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }

    #[test]
    fn warning_validates() {
        let u = build_warning(&admin_pk_hex(), &target_pk(), "off topic", 1_700_000_000);
        let signed = sign(u);
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }

    #[test]
    fn report_validates_without_admin_set_membership() {
        // Reports are filed by any user. Build with the admin key for signing
        // convenience, but the validator must not require admin membership.
        let u = build_report(
            &admin_pk_hex(),
            &"aa".repeat(32),
            &target_pk(),
            "spam",
            1_700_000_000,
        );
        let signed = sign(u);
        assert!(validate_moderation_event(&signed, &HashSet::new()).is_ok());
    }

    #[test]
    fn moderation_action_validates() {
        let u = build_moderation_action(
            &admin_pk_hex(),
            "act-123",
            "ban",
            Some(&target_pk()),
            1_700_000_000,
            "banned spammer",
        );
        let signed = sign(u);
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }

    // ---- error cases ----

    #[test]
    fn tampered_event_rejected_even_for_admin() {
        // A ban validly signed by the admin, then mutated after signing so its
        // id/signature no longer verify. Even though `pubkey` is in the admin
        // set and every d-tag check would pass, verification must reject it —
        // otherwise the pubkey field alone would authorise the action.
        let u = build_ban(&admin_pk_hex(), &target_pk(), "spam", 1_700_000_000);
        let mut signed = sign(u);
        // Mutate content post-signing: recomputed id no longer matches.
        signed.content = "tampered after signing".to_string();
        let err = validate_moderation_event(&signed, &admin_set()).unwrap_err();
        assert!(
            matches!(err, ModerationEventError::InvalidSignature(_)),
            "expected InvalidSignature, got: {err:?}"
        );
    }

    #[test]
    fn forged_admin_pubkey_rejected() {
        // Attacker signs a ban with their OWN key, then rewrites the pubkey
        // field to the admin's pubkey to impersonate an admin. The id/signature
        // were bound to the attacker's key, so verification rejects it before
        // the admin-set check ever trusts `pubkey`.
        let attacker = SigningKey::from_bytes((&[0x09u8; 32]).into()).unwrap();
        let attacker_pk = hex::encode(attacker.verifying_key().to_bytes());
        let u = build_ban(&attacker_pk, &target_pk(), "forged", 1_700_000_000);
        let mut signed = sign_event_deterministic(u, &attacker).unwrap();
        signed.pubkey = admin_pk_hex();
        let err = validate_moderation_event(&signed, &admin_set()).unwrap_err();
        assert!(
            matches!(err, ModerationEventError::InvalidSignature(_)),
            "expected InvalidSignature, got: {err:?}"
        );
    }

    #[test]
    fn non_admin_cannot_ban() {
        let u = build_ban(&admin_pk_hex(), &target_pk(), "spam", 1_700_000_000);
        let signed = sign(u);
        let err = validate_moderation_event(&signed, &HashSet::new()).unwrap_err();
        assert!(matches!(err, ModerationEventError::NotAdmin { .. }));
    }

    #[test]
    fn unknown_kind_rejected() {
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: 1,
            tags: vec![vec!["d".to_string(), "x".to_string()]],
            content: String::new(),
        };
        let signed = sign(u);
        assert_eq!(
            validate_moderation_event(&signed, &admin_set()),
            Err(ModerationEventError::UnknownKind(1)),
        );
    }

    #[test]
    fn missing_d_tag_rejected() {
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_BAN,
            tags: vec![],
            content: String::new(),
        };
        let signed = sign(u);
        assert_eq!(
            validate_moderation_event(&signed, &admin_set()),
            Err(ModerationEventError::MissingDTag),
        );
    }

    #[test]
    fn ban_d_tag_must_be_admin_colon_target_hex64() {
        // Missing colon entirely — should fail with InvalidDTag
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_BAN,
            tags: vec![vec!["d".to_string(), "not-hex-no-colon".to_string()]],
            content: String::new(),
        };
        let signed = sign(u);
        let err = validate_moderation_event(&signed, &admin_set()).unwrap_err();
        assert!(matches!(
            err,
            ModerationEventError::InvalidDTag { kind: KIND_BAN, .. }
        ));

        // Colon present but invalid hex in admin part
        let u2 = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_BAN,
            tags: vec![vec!["d".to_string(), format!("not-hex:{}", target_pk())]],
            content: String::new(),
        };
        let signed2 = sign(u2);
        let err2 = validate_moderation_event(&signed2, &admin_set()).unwrap_err();
        assert!(matches!(
            err2,
            ModerationEventError::InvalidDTag { kind: KIND_BAN, .. }
        ));
    }

    #[test]
    fn mute_with_garbage_expires_rejected() {
        let mut u = build_mute(&admin_pk_hex(), &target_pk(), 0, "r", 1_700_000_000);
        u.tags
            .push(vec!["expiration".to_string(), "tomorrow".to_string()]);
        let signed = sign(u);
        assert!(matches!(
            validate_moderation_event(&signed, &admin_set()),
            Err(ModerationEventError::InvalidExpires(_)),
        ));
    }

    #[test]
    fn report_without_p_tag_rejected() {
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_REPORT,
            tags: vec![
                vec!["d".to_string(), "aa".repeat(32)],
                vec!["e".to_string(), "aa".repeat(32)],
            ],
            content: "spam".to_string(),
        };
        let signed = sign(u);
        assert_eq!(
            validate_moderation_event(&signed, &HashSet::new()),
            Err(ModerationEventError::ReportMissingP),
        );
    }

    #[test]
    fn warning_d_tag_requires_colon_format() {
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_WARNING,
            tags: vec![vec!["d".to_string(), target_pk()]],
            content: "r".to_string(),
        };
        let signed = sign(u);
        assert!(matches!(
            validate_moderation_event(&signed, &admin_set()),
            Err(ModerationEventError::InvalidDTag {
                kind: KIND_WARNING,
                ..
            }),
        ));
    }

    #[test]
    fn d_tag_of_works() {
        let u = build_ban(&admin_pk_hex(), &target_pk(), "x", 1);
        let expected = format!("{}:{}", admin_pk_hex(), target_pk());
        assert_eq!(d_tag_of(&u), Some(expected.as_str()));
    }

    // ---- P0-3: timed-mute expiry round-trips through the `expiration` tag ----

    #[test]
    fn timed_mute_expiry_round_trips_end_to_end() {
        // Build a timed mute, then run it back through the validator/parse path.
        // The parsed expiry must equal the input, proving the tag name
        // (`expiration`, NIP-40) is consistent end-to-end within core.
        let now = 1_700_000_000u64;
        let expires_at = now + 3600;
        let u = build_mute(&admin_pk_hex(), &target_pk(), expires_at, "cool down", now);
        let signed = sign(u);

        // Validator accepts the timed mute (parses the expiration tag).
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
        // The expiry parses back to exactly what we put in.
        assert_eq!(mute_expires_at(&signed).unwrap(), Some(expires_at));

        // The raw tag carries the NIP-40 `expiration` name, never the old `expires`.
        assert_eq!(
            first_tag_value(&signed, "expiration"),
            Some(expires_at.to_string().as_str())
        );
        assert_eq!(first_tag_value(&signed, "expires"), None);
    }

    // ---- P1-5: d-tag admin namespace must be bound to the signing pubkey ----

    #[test]
    fn ban_with_foreign_admin_namespace_rejected() {
        // A valid admin signs a ban whose d-tag names a DIFFERENT admin's
        // namespace. The signer is in the admin set, but the d-tag admin half
        // is not the signer's pubkey, so it must be rejected (slot hijack).
        let other_admin = "ab".repeat(32);
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_BAN,
            tags: vec![
                vec!["d".to_string(), format!("{}:{}", other_admin, target_pk())],
                vec!["p".to_string(), target_pk()],
            ],
            content: "hijack".to_string(),
        };
        let signed = sign(u);
        let err = validate_moderation_event(&signed, &admin_set()).unwrap_err();
        assert!(matches!(
            err,
            ModerationEventError::InvalidDTag { kind: KIND_BAN, .. }
        ));
    }

    #[test]
    fn unmute_with_foreign_admin_namespace_rejected() {
        // Same binding check applies to the unmute (revocation) kind.
        let other_admin = "cd".repeat(32);
        let u = UnsignedEvent {
            pubkey: admin_pk_hex(),
            created_at: 1_700_000_000,
            kind: KIND_UNMUTE,
            tags: vec![
                vec!["d".to_string(), format!("{}:{}", other_admin, target_pk())],
                vec!["p".to_string(), target_pk()],
            ],
            content: "hijack".to_string(),
        };
        let signed = sign(u);
        let err = validate_moderation_event(&signed, &admin_set()).unwrap_err();
        assert!(matches!(
            err,
            ModerationEventError::InvalidDTag {
                kind: KIND_UNMUTE,
                ..
            }
        ));
    }

    #[test]
    fn unban_builds_and_validates() {
        let u = build_unban(&admin_pk_hex(), &target_pk(), "pardoned", 1_700_000_000);
        let signed = sign(u);
        assert_eq!(signed.kind, KIND_UNBAN);
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }

    #[test]
    fn unmute_builds_and_validates() {
        let u = build_unmute(
            &admin_pk_hex(),
            &target_pk(),
            "cooldown over",
            1_700_000_000,
        );
        let signed = sign(u);
        assert_eq!(signed.kind, KIND_UNMUTE);
        assert!(validate_moderation_event(&signed, &admin_set()).is_ok());
    }
}
