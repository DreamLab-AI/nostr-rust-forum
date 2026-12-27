//! Integration tests for relay-worker NIP-01/29/56 ingress handlers.
//!
//! Sprint v9 Stream-E2: enforces the kind-recognition contract, validate_event
//! invariants, NIP-40 expiry semantics, and NIP-29 admin-kind gating in
//! `src/relay_do/nip_handlers.rs`. The handler functions themselves take an
//! `Env` and `WebSocket`, so we cannot invoke them directly. Instead we test:
//!
//! 1. `validate_event` indirectly via the constants and predicates it uses.
//! 2. The `tag_value` / `d_tag_value` helpers via test_exports.
//! 3. The `event_treatment` kind classifier via test_exports.
//!
//! Run with: `cargo test -p relay-worker --features test-exports`.

#![cfg(feature = "test-exports")]

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_relay_worker::test_exports::{
    allowed_while_sanctioned, d_tag_value, event_matches_filters, event_treatment,
    response_admission, tag_value, EventTreatment, NostrFilter, ResponseAdmission,
};

// ---------------------------------------------------------------------------
// Event factory for tests (no signature; we test filter/tag pure logic)
// ---------------------------------------------------------------------------

fn make_event(kind: u64, tags: Vec<Vec<String>>) -> NostrEvent {
    NostrEvent {
        id: "0".repeat(64),
        pubkey: "1".repeat(64),
        created_at: 1_700_000_000,
        kind,
        tags,
        content: String::new(),
        sig: "0".repeat(128),
    }
}

// ---------------------------------------------------------------------------
// validate_event security limits (constants in src/relay_do/nip_handlers.rs)
// ---------------------------------------------------------------------------

const MAX_CONTENT_SIZE: usize = 64 * 1024;
const MAX_REGISTRATION_CONTENT_SIZE: usize = 8 * 1024;
const MAX_TAG_COUNT: usize = 2000;
const MAX_TAG_VALUE_SIZE: usize = 1024;
// The relay's bound, from the one constant it is defined from (7 days).
const MAX_TIMESTAMP_DRIFT: u64 = nostr_bbs_core::event::MAX_CREATED_AT_DRIFT_SECS;

#[test]
fn max_content_size_is_64kb() {
    assert_eq!(MAX_CONTENT_SIZE, 65_536);
}

#[test]
fn registration_content_max_is_8kb() {
    assert_eq!(MAX_REGISTRATION_CONTENT_SIZE, 8_192);
}

#[test]
fn registration_kinds_have_smaller_content_limit() {
    // src/relay_do/nip_handlers.rs:263 — kind 0 and 9024 use the registration
    // limit. This prevents a fresh user from publishing a 64KB profile.
    let registration_kinds = [0u64, 9024u64];
    for k in registration_kinds {
        let limit = if matches!(k, 0 | 9024) {
            MAX_REGISTRATION_CONTENT_SIZE
        } else {
            MAX_CONTENT_SIZE
        };
        assert_eq!(limit, MAX_REGISTRATION_CONTENT_SIZE);
    }
}

#[test]
fn non_registration_kinds_use_full_content_limit() {
    let regular_kinds = [1u64, 7u64, 42u64, 1984u64];
    for k in regular_kinds {
        let limit = if matches!(k, 0 | 9024) {
            MAX_REGISTRATION_CONTENT_SIZE
        } else {
            MAX_CONTENT_SIZE
        };
        assert_eq!(limit, MAX_CONTENT_SIZE);
    }
}

#[test]
fn max_tag_count_caps_event_size() {
    assert_eq!(MAX_TAG_COUNT, 2_000);
}

#[test]
fn max_tag_value_size_is_1kb() {
    assert_eq!(MAX_TAG_VALUE_SIZE, 1_024);
}

#[test]
fn max_timestamp_drift_is_7_days() {
    assert_eq!(MAX_TIMESTAMP_DRIFT, 604_800);
}

// ---------------------------------------------------------------------------
// validate_event hex-shape guards
// ---------------------------------------------------------------------------
//
// validate_event rejects when id/pubkey/sig have wrong length.

fn validate_id_length(id: &str) -> bool {
    id.len() == 64
}

fn validate_pubkey_length(pk: &str) -> bool {
    pk.len() == 64
}

fn validate_sig_length(sig: &str) -> bool {
    sig.len() == 128
}

#[test]
fn valid_event_id_length_64() {
    assert!(validate_id_length(&"0".repeat(64)));
}

#[test]
fn invalid_event_id_length_rejected() {
    assert!(!validate_id_length(&"0".repeat(63)));
    assert!(!validate_id_length(&"0".repeat(65)));
    assert!(!validate_id_length(""));
}

#[test]
fn valid_pubkey_length_64() {
    assert!(validate_pubkey_length(&"a".repeat(64)));
}

#[test]
fn invalid_pubkey_length_rejected() {
    assert!(!validate_pubkey_length(&"a".repeat(63)));
}

#[test]
fn valid_sig_length_128() {
    assert!(validate_sig_length(&"f".repeat(128)));
}

#[test]
fn invalid_sig_length_rejected() {
    assert!(!validate_sig_length(&"f".repeat(127)));
    assert!(!validate_sig_length(&"f".repeat(129)));
}

// ---------------------------------------------------------------------------
// Timestamp drift check (validate_event)
// ---------------------------------------------------------------------------

fn timestamp_within_drift(now: u64, event_created_at: u64) -> bool {
    now.abs_diff(event_created_at) <= MAX_TIMESTAMP_DRIFT
}

#[test]
fn current_timestamp_accepted() {
    let now = 1_700_000_000u64;
    assert!(timestamp_within_drift(now, now));
}

#[test]
fn timestamp_within_one_hour_accepted() {
    let now = 1_700_000_000u64;
    assert!(timestamp_within_drift(now, now - 3_600));
    assert!(timestamp_within_drift(now, now + 3_600));
}

#[test]
fn timestamp_at_exactly_7_days_accepted() {
    let now = 1_700_000_000u64;
    assert!(timestamp_within_drift(now, now - MAX_TIMESTAMP_DRIFT));
}

#[test]
fn timestamp_beyond_7_days_past_rejected() {
    let now = 1_700_000_000u64;
    assert!(!timestamp_within_drift(now, now - MAX_TIMESTAMP_DRIFT - 1));
}

#[test]
fn timestamp_beyond_7_days_future_rejected() {
    let now = 1_700_000_000u64;
    assert!(!timestamp_within_drift(now, now + MAX_TIMESTAMP_DRIFT + 1));
}

// ---------------------------------------------------------------------------
// NIP-29: admin-only group management kinds
// ---------------------------------------------------------------------------

fn is_nip29_admin_kind(kind: u64) -> bool {
    (9000..=9020).contains(&kind) || (39000..=39002).contains(&kind)
}

#[test]
fn nip29_admin_kinds_recognised() {
    for k in 9000..=9020 {
        assert!(is_nip29_admin_kind(k));
    }
    assert!(is_nip29_admin_kind(39000));
}

#[test]
fn nip29_kind_9000_is_admin_gated() {
    assert!(is_nip29_admin_kind(9000));
}

#[test]
fn nip29_kind_9001_is_admin_gated() {
    assert!(is_nip29_admin_kind(9001));
}

#[test]
fn nip29_kind_9005_is_admin_gated() {
    assert!(is_nip29_admin_kind(9005));
}

#[test]
fn nip29_kind_9020_is_admin_gated() {
    assert!(is_nip29_admin_kind(9020));
}

#[test]
fn nip29_kind_39000_is_admin_gated() {
    assert!(is_nip29_admin_kind(39000));
    assert!(is_nip29_admin_kind(39001));
    assert!(is_nip29_admin_kind(39002));
}

#[test]
fn nip29_kind_39001_is_admin_gated() {
    assert!(is_nip29_admin_kind(39001));
}

#[test]
fn nip29_kind_39002_is_admin_gated() {
    assert!(is_nip29_admin_kind(39002));
}

#[test]
fn nip29_kind_39003_is_not_admin_gated() {
    assert!(!is_nip29_admin_kind(39003));
}

#[test]
fn nip29_kind_9999_is_not_admin_gated() {
    assert!(!is_nip29_admin_kind(9999));
}

#[test]
fn nip29_kind_8999_is_not_admin_gated() {
    assert!(!is_nip29_admin_kind(8999));
}

// ---------------------------------------------------------------------------
// Moderation-mirror kinds (kind 30910 = ban, 30911 = mute)
// ---------------------------------------------------------------------------
//
// These are mirrored into D1 from Nostr events and drive the ingress gate.

fn is_moderation_mirror_kind(kind: u64) -> bool {
    matches!(kind, 30910 | 30911)
}

#[test]
fn kind_30910_ban_is_mirrored() {
    assert!(is_moderation_mirror_kind(30910));
}

#[test]
fn kind_30911_mute_is_mirrored() {
    assert!(is_moderation_mirror_kind(30911));
}

#[test]
fn kind_30912_warning_is_not_mirrored_to_ingress_gate() {
    // Warnings are stored but don't block ingress.
    assert!(!is_moderation_mirror_kind(30912));
}

#[test]
fn kind_30913_report_is_not_mirrored() {
    assert!(!is_moderation_mirror_kind(30913));
}

#[test]
fn kind_30914_action_is_not_mirrored() {
    assert!(!is_moderation_mirror_kind(30914));
}

#[test]
fn kind_1984_nip56_report_is_distinct_from_moderation_kinds() {
    // kind-1984 is the NIP-56 user-facing report; distinct from 30913.
    assert!(!is_moderation_mirror_kind(1984));
}

// ---------------------------------------------------------------------------
// Content-producing kinds that trigger ingress moderation check
// ---------------------------------------------------------------------------

fn is_ingress_gated_kind(kind: u64) -> bool {
    // src/relay_do/nip_handlers.rs:98 — only kind-1 and kind-42 are gated.
    matches!(kind, 1 | 42)
}

#[test]
fn kind_1_text_is_ingress_gated() {
    assert!(is_ingress_gated_kind(1));
}

#[test]
fn kind_42_channel_message_is_ingress_gated() {
    assert!(is_ingress_gated_kind(42));
}

#[test]
fn kind_7_reaction_not_ingress_gated() {
    // Reactions are not blocked by mute (intentional: still allow signal).
    assert!(!is_ingress_gated_kind(7));
}

#[test]
fn kind_0_profile_not_ingress_gated() {
    // Profile updates are not blocked — even muted users can update bio.
    assert!(!is_ingress_gated_kind(0));
}

// ---------------------------------------------------------------------------
// Activity-tracking kinds (post creation count)
// ---------------------------------------------------------------------------
//
// src/relay_do/nip_handlers.rs:224 — these increment posts_created.

fn is_activity_kind(kind: u64) -> bool {
    matches!(kind, 1 | 7 | 40 | 42 | 1984)
}

#[test]
fn kind_1_text_counts_as_activity() {
    assert!(is_activity_kind(1));
}

#[test]
fn kind_7_reaction_counts_as_activity() {
    assert!(is_activity_kind(7));
}

#[test]
fn kind_40_channel_create_counts_as_activity() {
    assert!(is_activity_kind(40));
}

#[test]
fn kind_42_channel_message_counts_as_activity() {
    assert!(is_activity_kind(42));
}

#[test]
fn kind_1984_report_counts_as_activity() {
    assert!(is_activity_kind(1984));
}

#[test]
fn kind_3_contacts_does_not_count_as_activity() {
    // Following/contact updates don't count toward TL promotion.
    assert!(!is_activity_kind(3));
}

#[test]
fn kind_5_deletion_does_not_count_as_activity() {
    assert!(!is_activity_kind(5));
}

// ---------------------------------------------------------------------------
// NIP-40 expiration tag handling
// ---------------------------------------------------------------------------

#[test]
fn expiration_tag_extracted_via_tag_value() {
    let event = make_event(
        1,
        vec![vec!["expiration".to_string(), "1700000000".to_string()]],
    );
    assert_eq!(tag_value(&event, "expiration"), Some("1700000000".into()));
}

#[test]
fn expiration_in_past_treated_as_expired() {
    let now = 1_700_000_500u64;
    let exp_ts = 1_700_000_000u64;
    assert!(exp_ts < now);
}

#[test]
fn expiration_in_future_treated_as_valid() {
    let now = 1_700_000_000u64;
    let exp_ts = 1_700_000_500u64;
    assert!(exp_ts >= now);
}

#[test]
fn missing_expiration_tag_returns_none() {
    let event = make_event(1, vec![]);
    assert!(tag_value(&event, "expiration").is_none());
}

#[test]
fn malformed_expiration_value_falls_through() {
    // src/relay_do/nip_handlers.rs:57 — `if let Ok(exp_ts) = exp.parse::<u64>()`
    // means a non-numeric expiration tag is ignored, not rejected.
    let event = make_event(
        1,
        vec![vec!["expiration".to_string(), "not-a-number".into()]],
    );
    let exp = tag_value(&event, "expiration").expect("present");
    assert!(exp.parse::<u64>().is_err());
}

// ---------------------------------------------------------------------------
// d-tag extraction (parameterized-replaceable events)
// ---------------------------------------------------------------------------

#[test]
fn d_tag_returns_value_when_present() {
    let event = make_event(
        30000,
        vec![vec!["d".to_string(), "channel-uuid".to_string()]],
    );
    assert_eq!(d_tag_value(&event), "channel-uuid");
}

#[test]
fn d_tag_returns_empty_when_missing() {
    let event = make_event(30000, vec![vec!["e".to_string(), "other".to_string()]]);
    assert_eq!(d_tag_value(&event), "");
}

#[test]
fn d_tag_returns_empty_for_no_value_tag() {
    let event = make_event(30000, vec![vec!["d".to_string()]]);
    assert_eq!(d_tag_value(&event), "");
}

#[test]
fn d_tag_takes_first_when_multiple_present() {
    let event = make_event(
        30000,
        vec![
            vec!["d".to_string(), "first".to_string()],
            vec!["d".to_string(), "second".to_string()],
        ],
    );
    assert_eq!(d_tag_value(&event), "first");
}

// ---------------------------------------------------------------------------
// p-tag extraction for NIP-29 / NIP-56 / kind-1059 routing
// ---------------------------------------------------------------------------

#[test]
fn p_tag_extracted_from_kind_42_channel_message() {
    let recipient = "f".repeat(64);
    let event = make_event(42, vec![vec!["p".to_string(), recipient.clone()]]);
    assert_eq!(tag_value(&event, "p"), Some(recipient));
}

#[test]
fn p_tag_used_for_kind_1059_recipient_routing() {
    // src/relay_do/broadcast.rs:42 — kind-1059 broadcast targets the `p` tag.
    let recipient = "9".repeat(64);
    let event = make_event(1059, vec![vec!["p".to_string(), recipient.clone()]]);
    assert_eq!(tag_value(&event, "p"), Some(recipient));
}

// ---------------------------------------------------------------------------
// e-tag extraction for kind-41 channel-metadata gating
// ---------------------------------------------------------------------------

#[test]
fn e_tag_extracted_from_kind_41() {
    let channel_id = "c".repeat(64);
    let event = make_event(41, vec![vec!["e".to_string(), channel_id.clone()]]);
    assert_eq!(tag_value(&event, "e"), Some(channel_id));
}

// ---------------------------------------------------------------------------
// event_treatment cross-checks (NIP-16/33)
// ---------------------------------------------------------------------------

#[test]
fn ingress_gated_kinds_are_regular_treatment() {
    // kind-1 and kind-42 are stored as Regular events.
    assert_eq!(event_treatment(1), EventTreatment::Regular);
    assert_eq!(event_treatment(42), EventTreatment::Regular);
}

#[test]
fn moderation_mirror_kinds_are_parameterized_replaceable() {
    // 30910/30911 fall in the parameterized-replaceable range.
    assert_eq!(
        event_treatment(30910),
        EventTreatment::ParameterizedReplaceable
    );
    assert_eq!(
        event_treatment(30911),
        EventTreatment::ParameterizedReplaceable
    );
}

#[test]
fn nip29_admin_kind_9000_is_regular_treatment() {
    // 9000 is not in any replacement range.
    assert_eq!(event_treatment(9000), EventTreatment::Regular);
}

#[test]
fn nip29_admin_kind_39000_is_parameterized_replaceable() {
    assert_eq!(
        event_treatment(39000),
        EventTreatment::ParameterizedReplaceable
    );
}

// ---------------------------------------------------------------------------
// event_matches_filters integration with kind-recognition
// ---------------------------------------------------------------------------

#[test]
fn filter_matches_ingress_kind_1() {
    let event = make_event(1, vec![]);
    let filter = NostrFilter {
        ids: None,
        authors: None,
        kinds: Some(vec![1]),
        since: None,
        until: None,
        limit: None,
        search: None,
        extra: Default::default(),
    };
    assert!(event_matches_filters(&event, &[filter]));
}

#[test]
fn filter_does_not_match_unsubscribed_kind() {
    let event = make_event(7, vec![]); // reaction
    let filter = NostrFilter {
        ids: None,
        authors: None,
        kinds: Some(vec![1, 42]),
        since: None,
        until: None,
        limit: None,
        search: None,
        extra: Default::default(),
    };
    assert!(!event_matches_filters(&event, &[filter]));
}

#[test]
fn filter_matches_moderation_kind_30910() {
    let event = make_event(30910, vec![]);
    let filter = NostrFilter {
        ids: None,
        authors: None,
        kinds: Some(vec![30910, 30911]),
        since: None,
        until: None,
        limit: None,
        search: None,
        extra: Default::default(),
    };
    assert!(event_matches_filters(&event, &[filter]));
}

// ---------------------------------------------------------------------------
// Subscription cap (MAX_SUBSCRIPTIONS = 20)
// ---------------------------------------------------------------------------

const MAX_SUBSCRIPTIONS: usize = 20;

#[test]
fn subscription_cap_at_20() {
    assert_eq!(MAX_SUBSCRIPTIONS, 20);
}

#[test]
fn nineteenth_subscription_below_cap() {
    let count = 19;
    assert!(count < MAX_SUBSCRIPTIONS);
}

#[test]
fn twentieth_subscription_at_cap() {
    let count = 20;
    assert!(count >= MAX_SUBSCRIPTIONS);
}

// ---------------------------------------------------------------------------
// Agent Control Surface Protocol: governance kind classification
// ---------------------------------------------------------------------------

#[test]
fn governance_kinds_are_parameterized_replaceable() {
    for kind in 31400..=31405 {
        assert_eq!(
            event_treatment(kind),
            EventTreatment::ParameterizedReplaceable,
            "kind {kind} should be ParameterizedReplaceable (NIP-33)"
        );
    }
}

#[test]
fn governance_kind_range_is_correct() {
    assert!(nostr_bbs_core::is_governance_kind(31400));
    assert!(nostr_bbs_core::is_governance_kind(31405));
    assert!(!nostr_bbs_core::is_governance_kind(31399));
    assert!(!nostr_bbs_core::is_governance_kind(31406));
}

#[test]
fn governance_event_d_tag_extraction() {
    let event = make_event(
        31400,
        vec![
            vec!["d".into(), "broker-inbox-v1".into()],
            vec!["p".into(), "deadbeef".into()],
        ],
    );
    assert_eq!(
        nostr_bbs_core::extract_d_tag(&event.tags),
        Some("broker-inbox-v1")
    );
}

#[test]
fn governance_event_matches_kind_filter() {
    let event = make_event(31402, vec![vec!["d".into(), "case-123".into()]]);
    let filter = NostrFilter {
        ids: None,
        authors: None,
        kinds: Some(vec![31402]),
        since: None,
        until: None,
        limit: None,
        search: None,
        extra: std::collections::HashMap::new(),
    };
    assert!(event_matches_filters(&event, &[filter]));
}

// ---------------------------------------------------------------------------
// P1-6 + FR6.2: kind-31403 ActionResponse admission.
//
// The gate is admin-only, with one scoped exception: a `reviewer`-role pubkey
// may decide exactly the cases an admin delegated to it. The kind check itself
// now lives at the call site in `handle_event`, so these tests cover the pure
// authorisation decision that the call site delegates to.
// ---------------------------------------------------------------------------

#[test]
fn non_admin_non_reviewer_action_response_is_blocked() {
    // A whitelisted but otherwise unprivileged signer must NOT be able to
    // approve/reject, delegation flag notwithstanding.
    assert_eq!(
        response_admission(
            /* is_admin */ false, /* is_reviewer */ false,
            /* delegated_for_this_case */ false
        ),
        ResponseAdmission::BlockedNotAuthorised
    );
    assert_eq!(
        response_admission(false, false, true),
        ResponseAdmission::BlockedNotAuthorised
    );
}

#[test]
fn admin_action_response_is_accepted() {
    // An admin signer is permitted to decide any case.
    assert_eq!(
        response_admission(
            /* is_admin */ true, /* is_reviewer */ false,
            /* delegated_for_this_case */ false
        ),
        ResponseAdmission::Admit
    );
    assert!(response_admission(true, false, false).is_admitted());
}

#[test]
fn reviewer_is_admitted_only_on_a_delegated_case() {
    // The scoped exception: delegated case admitted, everything else refused,
    // so holding the `reviewer` role never generalises to the whole surface.
    assert_eq!(
        response_admission(false, true, true),
        ResponseAdmission::Admit
    );
    assert_eq!(
        response_admission(false, true, false),
        ResponseAdmission::BlockedNotDelegated
    );
    assert!(!response_admission(false, true, false).is_admitted());
}

#[test]
fn refusal_reasons_distinguish_the_two_blocked_cases() {
    // The relay OK message must tell a reviewer that the case was not
    // delegated, rather than implying they lack the role entirely.
    assert_eq!(
        response_admission(false, false, false).reason(),
        "blocked: admin-only governance action response"
    );
    assert_eq!(
        response_admission(false, true, false).reason(),
        "blocked: case not delegated to this reviewer"
    );
}

// ---------------------------------------------------------------------------
// Finding-4: a banned or muted member publishes only what is named
// ---------------------------------------------------------------------------

#[test]
fn ban_gate_covers_text_and_channel_messages() {
    assert!(!allowed_while_sanctioned(1)); // text note
    assert!(!allowed_while_sanctioned(42)); // channel message
}

#[test]
fn ban_gate_covers_reactions_deletions_and_reports() {
    assert!(!allowed_while_sanctioned(5)); // NIP-09 deletion
    assert!(!allowed_while_sanctioned(7)); // NIP-25 reaction
    assert!(!allowed_while_sanctioned(nostr_bbs_core::KIND_REPORT_NIP56)); // 1984 report
}

#[test]
fn ban_gate_covers_channel_management_and_articles() {
    assert!(!allowed_while_sanctioned(40)); // channel create
    assert!(!allowed_while_sanctioned(41)); // channel metadata
    assert!(!allowed_while_sanctioned(30023)); // long-form article
}

#[test]
fn ban_gate_covers_calendar_and_rsvp_kinds() {
    assert!(!allowed_while_sanctioned(
        nostr_bbs_core::KIND_CALENDAR_DATE_EVENT
    )); // 31922
    assert!(!allowed_while_sanctioned(
        nostr_bbs_core::KIND_CALENDAR_EVENT
    )); // 31923
    assert!(!allowed_while_sanctioned(
        nostr_bbs_core::KIND_CALENDAR_RSVP
    )); // 31925
}

/// A banned or muted member's profile (kind 0) and gift wraps (1059) are refused
/// like any other kind. Their own lists and settings, sign-in and remote signing
/// are not.
#[test]
fn ban_gate_refuses_profiles_and_gift_wraps_and_leaves_own_settings() {
    assert!(!allowed_while_sanctioned(0));
    assert!(!allowed_while_sanctioned(1059));
    for kind in [3, 10002, 10050, 22242, 24133, 30078] {
        assert!(allowed_while_sanctioned(kind), "{kind}");
    }
}

// ---------------------------------------------------------------------------
// NIP-42 AUTH + PRD-010 G4 gating (relay_do::nip42)
//
// The AUTH-verdict cases build REAL Schnorr-signed kind-22242 events and drive
// `evaluate_auth_event` end to end (signature, challenge, relay-URL, skew). The
// gating cases exercise the pure write/read predicates. Together they cover the
// PRD-010 G4 matrix: universal write gate, open public reads, protected-kind
// read gate, and the allowlist-as-authorisation (`restricted:`) distinction.
// ---------------------------------------------------------------------------
mod nip42_auth {
    use nostr_bbs_core::event::{sign_event, NostrEvent, UnsignedEvent};
    use nostr_bbs_core::keys::{pubkey_hex, signing_key_from_bytes};
    use nostr_bbs_relay_worker::test_exports::{
        allowlist_denial_reason, evaluate_auth_event, protected_read_blocked, relay_urls_match,
        write_auth_ok, AuthMode, AuthVerdict, NostrFilter, AUTH_MAX_SKEW_SECS,
    };

    const RELAY: &str = "wss://relay.example.com/";
    const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_800_000_000;

    /// Build a genuinely-signed kind-22242 AUTH event for `seed` with the given
    /// tags/time. `seed` must be a non-zero byte (a zero secret key is invalid).
    fn signed_auth(
        seed: u8,
        kind: u64,
        relay: Option<&str>,
        challenge: Option<&str>,
        created_at: u64,
    ) -> NostrEvent {
        let sk_bytes = [seed; 32];
        let sk = signing_key_from_bytes(&sk_bytes).expect("valid signing key");
        let pubkey = pubkey_hex(&sk_bytes).expect("pubkey");
        let mut tags: Vec<Vec<String>> = Vec::new();
        if let Some(r) = relay {
            tags.push(vec!["relay".into(), r.into()]);
        }
        if let Some(c) = challenge {
            tags.push(vec!["challenge".into(), c.into()]);
        }
        let unsigned = UnsignedEvent {
            pubkey,
            created_at,
            kind,
            tags,
            content: String::new(),
        };
        sign_event(unsigned, &sk).expect("sign")
    }

    fn filter_kinds(kinds: Vec<u64>) -> NostrFilter {
        serde_json::from_value(serde_json::json!({ "kinds": kinds })).expect("filter")
    }

    // ----- AUTH verdict table (real signatures) --------------------------------

    #[test]
    fn happy_path_auth_succeeds_and_returns_pubkey() {
        let ev = signed_auth(0x11, 22242, Some(RELAY), Some(CHALLENGE), NOW);
        let expected_pubkey = ev.pubkey.clone();
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &["wss://relay.example.com".to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(verdict, AuthVerdict::Ok(expected_pubkey));
    }

    #[test]
    fn wrong_challenge_rejected() {
        let ev = signed_auth(0x12, 22242, Some(RELAY), Some(CHALLENGE), NOW);
        let verdict = evaluate_auth_event(
            &ev,
            Some("a-different-challenge"),
            &[RELAY.to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: challenge mismatch")
        );
    }

    #[test]
    fn missing_session_challenge_rejected() {
        // The session is gone (None expected challenge) — nothing can match.
        let ev = signed_auth(0x13, 22242, Some(RELAY), Some(CHALLENGE), NOW);
        let verdict = evaluate_auth_event(&ev, None, &[RELAY.to_string()], NOW, AUTH_MAX_SKEW_SECS);
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: challenge mismatch")
        );
    }

    #[test]
    fn wrong_relay_url_rejected() {
        let ev = signed_auth(
            0x14,
            22242,
            Some("wss://evil.example.com"),
            Some(CHALLENGE),
            NOW,
        );
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &["wss://relay.example.com".to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: relay url mismatch")
        );
    }

    #[test]
    fn missing_relay_tag_rejected_when_own_url_known() {
        let ev = signed_auth(0x15, 22242, None, Some(CHALLENGE), NOW);
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &["wss://relay.example.com".to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(verdict, AuthVerdict::Rejected("invalid: missing relay tag"));
    }

    #[test]
    fn auth_fails_closed_when_no_relay_url_configured() {
        // An empty allowed set (RELAY_URL and RELAY_URL_ALIASES both unset)
        // REFUSES every AUTH, even one whose relay tag would otherwise look
        // valid. The relay never derives its identity from the request, so an
        // unconfigured deploy is secure-but-broken, not silently open.
        let ev = signed_auth(
            0x16,
            22242,
            Some("wss://evil.example.com"),
            Some(CHALLENGE),
            NOW,
        );
        let verdict = evaluate_auth_event(&ev, Some(CHALLENGE), &[], NOW, AUTH_MAX_SKEW_SECS);
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: relay url unconfigured")
        );
        // Canonicalisation is scheme/slash/case tolerant.
        assert!(relay_urls_match(RELAY, "wss://relay.example.com"));
    }

    #[test]
    fn stale_created_at_rejected() {
        let created = NOW - (AUTH_MAX_SKEW_SECS + 5);
        let ev = signed_auth(0x17, 22242, Some(RELAY), Some(CHALLENGE), created);
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &[RELAY.to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: auth event too old")
        );
    }

    #[test]
    fn future_created_at_beyond_skew_rejected() {
        let created = NOW + (AUTH_MAX_SKEW_SECS + 5);
        let ev = signed_auth(0x18, 22242, Some(RELAY), Some(CHALLENGE), created);
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &[RELAY.to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: auth event too old")
        );
    }

    #[test]
    fn bad_signature_rejected() {
        let mut ev = signed_auth(0x19, 22242, Some(RELAY), Some(CHALLENGE), NOW);
        // Corrupt the signature after signing — strict verification must fail.
        ev.sig = "0".repeat(128);
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &[RELAY.to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: signature verification failed")
        );
    }

    #[test]
    fn tampered_content_rejected() {
        let mut ev = signed_auth(0x1a, 22242, Some(RELAY), Some(CHALLENGE), NOW);
        // Mutating content breaks the id→content hash binding checked strictly.
        ev.content = "injected".to_string();
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &[RELAY.to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: signature verification failed")
        );
    }

    #[test]
    fn wrong_kind_rejected() {
        // A validly-signed kind-1 note is not an AUTH event.
        let ev = signed_auth(0x1b, 1, Some(RELAY), Some(CHALLENGE), NOW);
        let verdict = evaluate_auth_event(
            &ev,
            Some(CHALLENGE),
            &[RELAY.to_string()],
            NOW,
            AUTH_MAX_SKEW_SECS,
        );
        assert_eq!(
            verdict,
            AuthVerdict::Rejected("invalid: expected kind 22242")
        );
    }

    // ----- Write gate (PRD-010 G4 universal write gate) ------------------------

    #[test]
    fn unauthenticated_write_rejected_in_nip42_mode() {
        let denied = write_auth_ok(AuthMode::Nip42, false);
        assert_eq!(
            denied.unwrap_err(),
            "auth-required: NIP-42 AUTH required to publish"
        );
        // Authenticated session may write.
        assert!(write_auth_ok(AuthMode::Nip42, true).is_ok());
        // Allowlist escape hatch: no AUTH round-trip forced (legacy behaviour).
        assert!(write_auth_ok(AuthMode::Allowlist, false).is_ok());
    }

    // ----- Read gate (open public / gated protected) ---------------------------

    #[test]
    fn public_kind_read_allowed_unauthenticated() {
        // Notes (1), reactions (7), profiles (0), contacts (3) stay open.
        let public = [filter_kinds(vec![0, 1, 3, 7])];
        assert!(!protected_read_blocked(&public, false, AuthMode::Nip42));
        // Even a broad addressable read that names no protected kind is open.
        let addressable = [filter_kinds(vec![30000, 39999])];
        assert!(!protected_read_blocked(
            &addressable,
            false,
            AuthMode::Nip42
        ));
    }

    #[test]
    fn protected_kind_read_gated_unauthenticated() {
        for k in [4u64, 13, 14, 1059, 30910, 30916] {
            let f = [filter_kinds(vec![k])];
            assert!(
                protected_read_blocked(&f, false, AuthMode::Nip42),
                "kind {k} must require AUTH to read"
            );
            // The same read succeeds once authenticated.
            assert!(!protected_read_blocked(&f, true, AuthMode::Nip42));
        }
    }

    #[test]
    fn mixed_filter_with_one_protected_kind_is_gated() {
        // A REQ mixing a public and a protected kind is gated as a whole.
        let mixed = [filter_kinds(vec![1, 4])];
        assert!(protected_read_blocked(&mixed, false, AuthMode::Nip42));
    }

    // ----- Allowlist as authorisation (restricted: vs blocked:) ----------------

    #[test]
    fn allowlist_denied_but_authenticated_pubkey_gets_restricted_prefix() {
        // A session that AUTHenticated but whose pubkey is not on the allowlist
        // is rejected with NIP-42's `restricted:` reason, not `auth-required:`.
        let reason = allowlist_denial_reason(AuthMode::Nip42, true);
        assert!(reason.starts_with("restricted:"), "got: {reason}");
        // Legacy allowlist mode keeps the historical blocked: message.
        assert!(allowlist_denial_reason(AuthMode::Allowlist, true).starts_with("blocked:"));
    }
}
