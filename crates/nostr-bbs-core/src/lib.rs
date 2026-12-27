//! Shared Nostr protocol primitives for the nostr-bbs forum.
//!
//! This crate provides the cryptographic and protocol building blocks shared
//! between the WASM client bridge and the Rust Cloudflare Workers. It covers:
//!
//! - **NIP-01** event creation, signing, and verification
//! - **NIP-44** encrypted direct messages (ChaCha20-Poly1305)
//! - **NIP-98** HTTP auth token creation and verification
//! - **DID:nostr** document generation (feature `did`; delegates to
//!   `solid_pod_rs::did_nostr_types`, which is AGPL-3.0-only, so the feature is
//!   off by default and a build that enables it is AGPL as a whole)
//! - **Key management** including HKDF derivation from WebAuthn PRF output
//! - **Value types** (`EventId`, `Timestamp`, `Tag`, etc.)
//!
//! ## DID:nostr conformance (closeout, 1.0.0-beta.4)
//!
//! The did-doc conformance fixture (`tests/fixtures/did-doc-conformance.json`)
//! and its `did_doc_load_and_validate` reference-vector gate were
//! re-canonicalised to the ADR-125 Multikey form, matching the upstream
//! `solid-pod-rs` CID v1.0 migration: the superseded 2019-suite /
//! `publicKeyHex` vectors are dropped, the fixture is byte-identical to the
//! canonical upstream document, and the minimum-vector gate is aligned to 7.
//! The rendered documents themselves are produced by `solid_pod_rs`
//! (`render_did_document_tier1` / `tier3`); this crate only adds the
//! forum-side Tier-1/Tier-3 conveniences and the conformance wiring.

pub mod attachment;
pub mod calendar;
pub mod coordinate;
pub mod deletion;
pub mod event;
pub mod gift_wrap;
pub mod groups;
pub mod keys;
pub mod moderation_events;
pub mod nip04;
pub mod nip19;
pub mod nip44;
pub mod nip98;
pub mod ontology_governance;
pub mod push;
pub mod signer;
pub mod thread;
pub mod types;

pub mod admin_shared;
pub mod admin_standing;
pub mod cors;
pub mod d1_helpers;
#[cfg(feature = "did")]
pub mod did;
pub mod feature_gate;
pub mod governance;
pub mod kanban;
#[cfg(feature = "did")]
pub mod pod_layout;
pub mod switches;
#[cfg(target_arch = "wasm32")]
pub mod wasm_bridge;
pub mod whitelist_sql;
pub mod zone_rotation_sql;

// ── Re-exports for ergonomic top-level use ─────────────────────────────────

pub use event::{
    compute_event_id, sign_event, sign_event_deterministic, sign_event_upstream,
    signing_key_to_upstream, verify_event, verify_event_strict, verify_events_batch, EventError,
    NostrEvent, PubkeyMismatch, UnsignedEvent,
};
pub use gift_wrap::{
    create_rumor_kind, gift_wrap, gift_wrap_kind, gift_wrap_pair_with_signer,
    gift_wrap_rumor_pair_with_signer, gift_wrap_rumor_with_signer, gift_wrap_with_signer,
    gift_wrap_with_signer_kind, unwrap_gift, unwrap_gift_kind, unwrap_gift_with_signer,
    unwrap_gift_with_signer_kind, GiftWrapError, RumorKind, SignerGiftWrapError, UnwrappedGift,
};
pub use keys::{
    derive_from_prf, derive_subkey, generate_keypair, Keypair, PublicKey, SecretKey, Signature,
};
pub use nip44::{decrypt as nip44_decrypt, encrypt as nip44_encrypt};
pub use nip98::{
    authorization_header as nip98_authorization_header,
    create_token as create_nip98_token,
    sign_request_header as nip98_sign_request_header,
    // Canonical verification entry point (new — preferred for all new code)
    verify_nip98,
    verify_nip98_with_replay,
    // Legacy aliases (backward-compatible, delegate to verify_token_full internally)
    verify_token as verify_nip98_token,
    verify_token_at as verify_nip98_token_at,
    verify_token_at_with_replay as verify_nip98_token_at_with_replay,
    verify_token_full as verify_nip98_token_full,
    Nip98Error,
    Nip98ReplayStore,
    Nip98Token as VerifiedToken,
    REPLAY_CACHE_TTL_SECS,
    TIMESTAMP_TOLERANCE as NIP98_TIMESTAMP_TOLERANCE,
};
pub use types::{EventId, Tag, Timestamp};

pub use calendar::{
    create_calendar_event, create_calendar_event_signer, create_calendar_event_signer_spec,
    create_date_calendar_event, create_rsvp, create_rsvp_signer, is_known_venue, read_venue_tag,
    read_zone_tag, set_venue_tag, set_zone_tag, to_free_busy, CalendarError, CalendarEventSpec,
    RsvpStatus, KIND_CALENDAR_DATE_EVENT, KIND_CALENDAR_EVENT, KIND_CALENDAR_RSVP, VENUE_PRIMARY,
    VENUE_SECONDARY, VENUE_TAG, ZONE_TAG,
};

pub use kanban::{
    agent_column, agent_intent_d, approval_response_tags, board_coord, card_coord,
    card_text_digest, card_to_approve, check_approved_entry, check_before_move,
    check_before_pending_move, check_request_form, create_agent_intent_signer,
    create_agent_prompt_intent_signer, create_board, create_board_signer, create_card,
    create_card_approval_request_signer, create_card_approval_response_signer,
    create_card_approval_response_with_reasoning_signer, create_card_due_event_signer,
    create_card_result_approval_request_signer, create_card_signer, decision_request_link,
    deletion_reveals_approval_entry, entry_requires_approval, entry_requires_approval_at,
    evaluate_pending_move, fold_board_cards, fold_cards, has_visible_text, is_kanban_approval_d,
    is_kanban_approval_request, is_kanban_case_d, is_kanban_case_tags, is_kanban_kind,
    is_refused_request_char, kanban_namespace_refusal, kanban_request_predates_namespace,
    parse_agent_intent, parse_approval_decision, parse_coord, quoted_request_text,
    read_card_result, request_decision, requests_answering_card, validate_agent_columns,
    AgentColumn, AgentColumnRefusal, AgentIntent, AnsweringRequest, ApprovalDecision,
    ApprovalFacts, ApprovalRefusal, ApprovedEntry, BoardColumn, CardCheckRefusal, CardInput,
    CardResult, CardResultRefusal, DecisionFacts, IntentReaders, IntentRefusal, KanbanBoard,
    KanbanCard, KanbanError, MoveToApprove, PendingMoveState, PinnedRef, ReferenceError,
    ResultStanding, ResultWriteRefusal, RunRef, AGENT_COL_TAG, AGENT_INTENT_D_PREFIX,
    AGENT_INTENT_TTL_SECS, APPROVAL_COL_TAG, CARD_TEXT_TAG, CARD_VERSION_TAG, COL_TAG, DUE_TAG,
    FUTURE_SKEW_SECS, KANBAN_APPROVAL_D_PREFIX, KANBAN_NAMESPACE_RESERVED,
    KANBAN_REQUEST_OUTSIDE_NAMESPACE, KIND_AGENT_INTENT, KIND_KANBAN_BOARD, KIND_KANBAN_CARD,
    MAX_REFERENCE_BYTES, MAX_REQUEST_TEXT_CHARS, MAX_RESULT_REFERENCE_BYTES, PENDING_MOVE_TAG,
    PROMPT_TAG, RANK_TAG, RESULT_TAG, RUN_TAG, STATUS_TAG,
};

pub use moderation_events::{
    build_ban, build_moderation_action, build_mute, build_report, build_unban, build_unmute,
    build_warning, d_tag_of, is_banned_or_muted_refusal, mute_expires_at,
    validate_moderation_event, ModerationEventError, ADMIN_ONLY_MOD_KINDS, BANNED_OR_MUTED_REFUSAL,
    KIND_BAN, KIND_MODERATION_ACTION, KIND_MUTE, KIND_REPORT, KIND_REPORT_NIP56, KIND_UNBAN,
    KIND_UNMUTE, KIND_WARNING, MOD_KINDS,
};

#[cfg(feature = "did")]
pub use did::{
    did_nostr_uri, format_multibase_public_key, format_multibase_schnorr, format_multibase_sec1,
    is_valid_hex_pubkey, parse_multibase_schnorr, parse_multibase_sec1,
    render_did_document_published, render_did_document_tier1, render_did_document_tier3,
    verify_webid_tag, well_known_path, NostrPubkey,
};
pub use nip04::{nip04_decrypt, nip04_encrypt, nip04_shared_secret, Nip04Error};
pub use nip19::{
    decode_naddr, decode_nevent, decode_note, decode_nprofile, decode_npub, decode_nsec,
    encode_naddr, encode_nevent, encode_note, encode_nprofile, encode_npub, encode_nsec, NAddr,
    NEvent, NProfile, Nip19Error,
};
pub use signer::{PrfSigner, Signer, SignerError};

pub use admin_shared::{
    admin_pubkeys_from_env_str, is_static_admin, IsAdminRow, PubkeyRow, ADMIN_PUBKEYS_VAR,
    MEMBERS_ADMIN_LIST_SQL, MEMBERS_IS_ADMIN_SQL, WHITELIST_ADMIN_LIST_SQL, WHITELIST_IS_ADMIN_SQL,
};
pub use cors::{CorsHeader, POD_CORS_HEADERS, STANDARD_CORS_HEADERS};

pub use governance::{
    extract_d_tag, extract_tag, is_governance_kind, ActionDef, ActionPriority, ActionRequest,
    ActionResponse, ActionStyle, FieldDef, FieldType, LayoutHint, PanelCapability, PanelDefinition,
    PanelSchema, RegisteredAgent, GOVERNANCE_KIND_RANGE, KIND_ACTION_REQUEST, KIND_ACTION_RESPONSE,
    KIND_PANEL_DEFINITION, KIND_PANEL_RETIRED, KIND_PANEL_STATE, KIND_PANEL_UPDATE,
};

pub use thread::{
    channel_message_tags, group_threads, is_thread_root, post_root_channel, reply_parent,
    thread_messages, ThreadInfo, MAX_PARENT_HOPS,
};
