# Changelog

All notable changes to `nostr-bbs-core` are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the crate adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- **Removed (breaking): `groups::create_group_metadata`.** It was deprecated. Use `groups::build_group_metadata`, which
  builds kind 39000 with a `d` tag as NIP-29 asks; `about` and `picture` are optional there. No other public item changes.

## [1.0.0-beta.31] — 2026-12-31

- **A new card version carries over the tags of the one it replaces.** `KanbanCard` and `CardInput` have a new field `tags`
  (breaking for a struct written out in full), and the new `KanbanCard::to_input` starts a version from the one before.
  Tags a field speaks for are written once, from the field, and keep their extra values when they still say the same. All
  others are carried over unchanged, in order. With `tags` empty the event is as before. `check_before_pending_move` and
  `check_before_move` return such an input. `CardInput` is now `PartialEq`.
- New `KanbanCard::expires_at`: when the relay stops keeping the card, if its author said so. A version with `deleted` set
  carries no `expiration` over, so that a deletion does not lapse.

## [1.0.0-beta.30] — 2026-12-30

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`.

- `nip98::create_token` and `sign_request_header` add a `nonce` tag, so the same request made twice in one second has two
  tokens. New function `nip98::create_token_with_nonce`. `create_token_at` is unchanged, and verifiers ignore the tag.
- `cors::POD_CORS_HEADERS` also exposes `Accept-Put`.

## [1.0.0-beta.29] — 2026-12-27

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`.

- `solid-pod-rs` 0.5.0-alpha.27 to 0.5.0-alpha.30 (caret requirement, optional, feature `did`).
- New module `admin_standing`: whether an admin who is suspended or silenced may change something, for a worker's admin
  routes. `admin_refusal` gives the answer, over what the caller reads through the `Admins` trait. `grant_refusal`
  says whether a key can be made an admin: a device key cannot. `Admins::is_member` says whether a device key still has an
  owner to answer for it, and `OWNER_GONE` is the refusal without one.

## [1.0.0-beta.28] — 2026-12-27

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`.

- New `BANNED_OR_MUTED_REFUSAL` and `is_banned_or_muted_refusal`: the relay's final refusal of what a banned or muted member
  sends, and whether an answer is that one.

## [1.0.0-beta.27] — 2026-12-23

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`.

- **New `check_request_form`**, `nostr-bbs-core`: whether a kanban approval request has the form an approver could sign
  for, judged from its tags alone. `card_to_approve` asks it first and accepts the same requests as before. A `board` that
  is no board's coordinate now reads `CardCheckRefusal::BadBoard`, where it read `NotForThisBoard`, and a request without
  `card_text` reads `TextNotNamed` before anything is said of its case, board or card. A `KanbanBoard` built by hand
  with a key that is not 64 lower-case hex digits is now `BadBoard` too.
- The stated minimum Rust version is 1.89, was 1.85, and an older `cargo` refuses the crate. The features `did` and
  `rate-limit` need 1.89, through `solid-pod-rs`; without them 1.87 is enough for the code, but a crate states one number.
- New `KanbanBoard::holds` and `fold_board_cards`: a board's cards, from the versions in its own zone. Use them instead of
  filtering by board before `fold_cards`, which is unchanged.
- **Behaviour change: `check_approved_entry` refuses a move whose title or description is not what the request asked
  about** (new `ApprovalRefusal::TextChanged`; a `match` on the enum needs the new arm). Requests built by this crate name
  the text in a `card_text` tag (`CARD_TEXT_TAG`, `card_text_digest`); one without it approves no move.
- New `card_to_approve` and `CardCheckRefusal`: the card an approval request is about, as its board shows it, if an approver
  may sign for it. A client calls it before signing an approval and shows the card and column it returns (`MoveToApprove`).
  It refuses a request that says something twice, blank or not at all, that also claims another case or panel, or that names
  a column the board does not have. `CardCheckRefusal` is `#[non_exhaustive]`: a `match` on it needs a wildcard arm.
- New `is_kanban_case_tags`: whether a request or decision is about a kanban card, by its tags.
- New `event::MAX_SUBSCRIPTIONS_PER_CONNECTION`: the relay's limit, for the relay and for clients.
- **Behaviour change: `create_card_approval_request_signer` refuses a title, card id or column** over 200 characters
  (`MAX_REQUEST_TEXT_CHARS`, `KanbanError::TextTooLong`), with no visible character (`has_visible_text`,
  `KanbanError::NoVisibleText`), or holding a control, separator, text-direction or invisible character
  (`is_refused_request_char` lists them, `KanbanError::UnsafeText` names the one found). The list includes tag characters,
  so the flags of England, Scotland and Wales are refused. Title and column are written as JSON strings
  (`quoted_request_text`). `KanbanError` gains these three variants; it was already `#[non_exhaustive]`.
- New `is_kanban_case_d`: whether a case id is a kanban request's, in the namespace or in the retro client's earlier form.
- New `approval_response_tags`: the tags of a decision on a kanban request, for a client that signs its own.
- New `governance::{CONTRACT_VERSION, CONTRACT_REVISION}`: the governance contract this crate implements.
- New module `switches`: the workers' on/off variables, read by one strict parser. `Switch::is_on` reads one; each switch
  says what it means when it is unset or unclear.
- `zone_rotation_sql::zone_rotation_enabled_var` is deprecated. It is on only for exactly `true`; use
  `switches::ZONE_ROTATION_ENABLED`, which also takes the other on-spellings.

### Added

- **Kanban contract amendment 1.2 (`contracts/kanban/v1/`, proposed, ADR-2035)**, `nostr-bbs-core`: agent columns
  (`agent_col`), pinned references, agent intents with a prompt (carrying instructions, not the card's text), approval requests that carry an agent's result, the
  standing of each result against its card, a person's client's checks before it writes, and `request_decision`, the
  decision on one request by the rule `evaluate_pending_move` uses. No relay or client writes
  them yet.

### Changed

- `create_agent_intent_signer` gives each intent its own `d`, the card version and a seven-day `expiration`, so each
  dispatch is kept under its own address. `KanbanError` gains `NotALiveCard`, `EncryptedCard`,
  `IntentReadableBeyondCard` and `ResultReferenceTooLong`.
- `is_refused_request_char` also refuses U+13430-U+1343F, the Egyptian hieroglyph format controls.
- A result request is not read with a `panel` tag or an `e` marked `appeal` or `supersedes`
  (`card_result_other_case`), and a board does not take one naming another zone, as `card_to_approve` refuses both.
- An agent column is refused when the agent's key is a forum admin's or the caller cannot tell
  (`agent_col_agent_is_admin`).

## [1.0.0-beta.26] — 2026-12-22

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`.

Governance contract amendment 1.1 is new here; 1.0.0-beta.25 implements revision 1.0.

- **Behaviour change: `verify_event` and `verify_event_strict` refuse a public key or signature that is not lower-case
  hex** (`EventError::InvalidPubkey`, `EventError::InvalidSignature`), as NIP-01 spells them. An event signed over an
  upper-case spelling of its author's key used to verify. The id already had to be lower case.
- **Behaviour change: `KanbanBoard::from_event` and `KanbanCard::from_event` read the first `d` tag,** as the relay stores
  it, and return `None` when it is empty. They skipped an empty one. `moderation_events` reads it the same way.
- New `ontology_governance::{decision_level_refusal, DECISION_LEVEL_MISMATCH}` (ADR-2013, governance contract 1.1).
- `ontology_governance::proposal_expiry_refusal` also refuses content that is not a JSON object
  (`PROPOSAL_CONTENT_UNREADABLE`), an expiry only inside `fields` with no `level` tag, a misspelt `staleAfter`, and a time
  with no UTC offset, which was read as UTC.
- `attachment`: the names, size limits and retention of the encrypted files of ADR-2052, which are ordinary age files;
  this crate does no encryption of them. `name_sealed_links` and `carries_key` keep such a file's key out of text shown
  or stored elsewhere (additive; new dependency: `percent-encoding`).

## [1.0.0-beta.25] — 2026-12-22

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`. Additive only.

- `attachment`: the types, size limits, object-name grammar and content checks for files attached to messages, shared
  by the pod worker and the forum client, and the `for` parameter that says what a public upload is for (additive).
- New `ontology_governance::{proposal_expiry_refusal, PROPOSAL_EXPIRY_UNREADABLE, PROPOSAL_LEVEL_MISSING}` and
  `ontology_governance::decision_adopts_proposal` (ADR-2013).
- New `governance::{panel_action_would_evict, PANEL_ACTION_REPLACES_RESPONSE}`. `panel_action` compares decision words
  trimmed and in lower case.
- New `governance::{panel_action, panel_action_refusal, PanelAction, PANEL_ACTION_UNKNOWN, DECISION_ACTIONS}`: a panel's
  own action, which decides no case.
- New `governance::{expired_proposal_refusal, PROPOSAL_EXPIRED}` (ADR-2013).
- New `nip98::normalise_pubkey` (ADR-2014).

## [1.0.0-beta.24] — 2026-12-21

Moves in lockstep with `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`.

**Breaking changes:**

- the `boot_profile` module is removed;
- the `sealed` module is removed;
- `KanbanError` gains `RequestWithoutCase` and `RequestOutsideKanbanNamespace` and is now `#[non_exhaustive]`, so a
  `match` on it needs a wildcard arm;
- `create_card_approval_response_signer` refuses a request with no `d`, or one outside the `kanban-approval:` namespace,
  which it used to accept.

### Removed

- **Breaking: the installed-app boot profile and wrapped-key record are no longer part of this crate's public API.** The
  `boot_profile` module and its root re-exports (`BootProfile`, `WrappedKeyEnvelope`, `is_pwa_boot`,
  `parse_boot_profile`, `resolve_pinned_zone_index`, `AES_*`, `BAKED_*`, `BOOTPROFILE_*`, `PWA_QUERY_*`) moved unchanged
  to the private workspace crate `nostr-bbs-client-core`. They are a project-specific construction, not a reusable
  format. Stored bytes and behaviour are unchanged.
- **Breaking: the sealed-original envelope is no longer part of this crate's public API** (owner ruling
  2026-12-20). The `sealed` module and its root re-exports (`channel_of`, `has_sealed_tag`, `open_sealed`,
  `parse_sealed`, `seal_original`, `SealError`, `SealedRef`, `SEALED_TAG`, `SEALED_VERSION`) moved unchanged to the
  workspace crate `nostr-bbs-sealed-original`, which is `publish = false`: a bespoke encryption envelope is kept
  private to the project rather than published as a reusable format. The wire format (ADR-2017) and every
  function's behaviour are unchanged. No crate outside this workspace used the module; a consumer that did must
  depend on the private crate by path or stop using the format.

### Changed

- **Wire bytes: `gift_wrap` serialises the sealed rumor in a fixed key order** (`id, pubkey, created_at, kind, tags,
  content`, rust-nostr's `UnsignedEvent` order). The position of `id` in the seal plaintext used to depend on whether
  `serde_json`'s `preserve_order` feature was unified into the build. The rumor id (NIP-01 array-form hash) is
  unchanged; the plaintext bytes, and so the seal ciphertext, differ from builds that put `id` first.
- **Wire bytes: a kanban approval decision (kind 31403) carries its request's `d`** instead of a random one, the
  binding the governance contract's 31403 uses, so it joins the request's case. `create_card_approval_response_signer`
  refuses a request with no `d` with the new `KanbanError::RequestWithoutCase` (a new variant of a public enum).
- **Breaking: `KanbanError` is `#[non_exhaustive]`** and gains `RequestWithoutCase` and
  `RequestOutsideKanbanNamespace`. A `match` on it outside this crate needs a wildcard arm (one breaking change,
  made once, so that later variants are not breaking).
- `ontology_governance::parse_rfc3339_utc` returns `None` instead of panicking when a multibyte character falls inside
  the date-time part.

### Added

- `coordinate`: one strict parser for an addressable coordinate and an event id (`Coordinate`, `CoordinateError`,
  `parse_coordinate`, `is_lower_hex64`, `deletion_coordinates`, `deletion_target_refusal`,
  `DELETION_TARGET_MALFORMED`).
- `governance`: the pre-storage rules a relay applies to a request, a decision, a supersession and an appeal, with their
  input types and refusal strings: `request_case_id`, `request_case_refusal` (`HeldCase`), `first_order_decision_refusal`
  (`DecidableCase`), `supersession_refusal` (`SupersededDecision`), `appeal_refusal` (`AppealedCase`), `appeal_d_refusal`,
  `decision_id_for_event`, and the `CASE_STATES_*` lists.
- `kanban`: the approval namespace (`KANBAN_APPROVAL_D_PREFIX`, `is_kanban_approval_d`, `kanban_namespace_refusal`,
  `kanban_request_predates_namespace`, `KANBAN_NAMESPACE_RESERVED`, `KANBAN_REQUEST_OUTSIDE_NAMESPACE`). New requests
  carry `d` = `kanban-approval:<random>`.
- `moderation_events`: a moderator's signed removal of content (`build_removal_attestation`,
  `removal_attestation_refusal`, `REMOVAL_ACTION`, `REMOVAL_ATTESTATION_*`) and the refusal of a decision a moderator
  removed (`removed_decision_refusal`, `DECISION_REMOVED_BY_MODERATION`).
- `governance::agent_namespace_refusal`, `agent_namespace_applies`, `case_prefix_refusal`, `case_prefixes_overlap`,
  `is_case_prefix_char`, `CasePrefixError`, `CASE_PREFIX_MAX_LEN`, `CASE_ID_OUTSIDE_AGENT_NAMESPACE`,
  `AGENT_CASE_PREFIX_UNASSIGNED`: the per-agent case-id namespace rule (additive).
- `governance::GOVERNANCE_EVENT_PROTECTED`, `PROJECTED_GOVERNANCE_KINDS`, `deletion_governance_addresses`: the relay's
  kind-5 refusal for projected governance envelopes (additive).
- `kanban::create_card_approval_response_with_reasoning_signer` (re-exported at the crate root): a kanban 31403 that
  carries the admin's rationale as `reasoning`, for a case the relay will gate under FR2.2. The existing
  `create_card_approval_response_signer` delegates to it with no rationale; its output is byte-identical.
- `tests/nip59_conformance.rs` and `contracts/nip59/v1/`: NIP-59 unwrap conformance vectors (test and data only).
- `governance::effective_tier_bound`, `governance::PanelAddress` and `governance::parse_panel_address` (ADR-2024
  operator-bound escalation panels). `effective_tier` is unchanged.
- `contracts/nip98/v1/`: a vendorable NIP-98 conformance corpus (17 signed presentations with expected outcomes and a
  `MANIFEST.sha256`), generated and checked by `tests/nip98_conformance.rs`. The upstream fixture loader now fails
  on a missing fixture instead of skipping.

### Fixed

- The package no longer carries the shared fixtures' provenance notes and checksum lists, which named paths on a build
  machine. The fixtures themselves still ship.
- The rustdoc of `nip98::is_canonical_pubkey` no longer begins with the description of the private `get_tag`.

## [1.0.0-beta.22] — 2026-12-10

### Changed

- **Behaviour change: the NIP-98 verifier refuses a pubkey that is not 64 lower-case hex characters.**
  `nip98::verify_token_full`, and therefore `verify_token` and `verify_nip98_with_replay`, now return
  `Nip98Error::InvalidPubkey` for an upper-case or mixed-case pubkey, even when the event id and signature are valid for
  that spelling. NIP-01 fixes the spelling, and consumers compare verified pubkeys as strings (pod names, ACL agents,
  quota rows), so a second spelling of one key was a second identity. The error message is now "invalid pubkey:
  expected 64 lower-case hex chars". A signer that emits lower-case hex, as `NostrEvent` builders in this crate do, is
  unaffected.

### Added

- `nip98::is_canonical_pubkey(&str) -> bool`: true for exactly 64 lower-case hex characters. Callers that take a pod or
  account key from a path or body can use it to refuse any other spelling.
- `pod_layout` (feature `did`): the pure parts of a pod's recorded WebID layout: `Layout` (re-exported from
  `solid-pod-rs`), the stored-value parser `parse_stored_layout` with `UnknownLayout`, `webid_for` and
  `card_document_url`, and the SQL text for the `quota_usage.profile_layout` column. `NULL` or no row is the legacy
  `profile/card` layout, `jsonld` is `profile/card.jsonld`, and anything else is an error, never read as legacy.
- A test that `render_did_document_tier3` names whichever WebID it is given for either layout (no code change).

### Dependencies

- `solid-pod-rs` 0.5.0-alpha.24 to 0.5.0-alpha.27 (caret requirement, optional, feature `did`).

## [1.0.0-beta.21] — 2026-12-09

### Changed

- `sealed` check 7 (in `open_sealed` and `open_sealed_with_conversation_key`) now enforces the exact
  outer tag shape `build_envelope` writes: `["e", channel, "", "root"]` once, the `zk` and `sealed`
  tags, and at most one of `["e", <64-hex topic>, "", "reply"]` or `["t", "topic"]`, each `e` tag
  with exactly four elements and an empty relay hint. Outer `t`, `q`, `a`, `E`/`P` or `subject`
  tags, a relay hint, or extra elements are refused with `SealError::ChannelMismatch`. Envelopes
  written by earlier versions have this shape and still open.

### Added

- `sealed::reply_root_of` and `sealed::is_topic_root`, with `sealed::TOPIC_MARKER`: `seal_original`
  copies a reply's topic onto the envelope as a last outer `["e", <topic>, "", "reply"]` tag and
  marks a root-shaped original with `["t", "topic"]`, so a relay can page a section's topics and a
  topic's replies without seeing inside. The sealed version marker stays 1.
- `kanban` approval columns: `ApprovalFacts`, `DecisionFacts`, `ApprovedEntry`, `ApprovalRefusal`,
  `check_approved_entry`, `entry_requires_approval` / `entry_requires_approval_at`,
  `deletion_reveals_approval_entry`, `decision_request_link`, `PendingMoveState` /
  `evaluate_pending_move` and `FUTURE_SKEW_SECS`, the pure checks behind the relay's kanban
  approval gate.
- `BootProfile::pubkey` (optional, omitted when absent) and `BootProfile::with_pubkey`: binds an
  installed-app profile to the identity it was baked for. A malformed value fails validation.
- `event::MAX_CREATED_AT_DRIFT_SECS` (seven days): how far an event's `created_at` may lie from the
  relay's clock.
- `zone_rotation_sql`: the `ZONE_ROTATION_ENABLED` switch and the demotion-queue SQL for key
  rotation on removal from an encrypted zone (ADR-2040, off by default).
- `nip44::encrypt_with_conversation_key`: NIP-44 v2 encryption under a precomputed conversation
  key (counterpart of `decrypt_with_conversation_key`); same length rules and output as `encrypt`.
- `sealed::OriginalSealer`: bulk sealing into one zone key; validates the zone key and derives the
  conversation key once, then seals each original exactly as `seal_original` (same checks, tags,
  signer; fresh nonce). `Send + Sync`.
- `nip44::decrypt_with_conversation_key`: NIP-44 v2 decryption with a conversation key the
  caller already derived, for readers decrypting many messages from one peer. Same payload
  checks as `nip44::decrypt` (size bound, base64, version `0x02`), then upstream
  `nip44::v2::decrypt_to_bytes`; no new cryptography.
- `sealed::open_sealed_with_conversation_key(outer, author_pk, conversation_key)`:
  `open_sealed` with a precomputed `conversation_key(zone_sk, author_pk)`. The key is bound
  to its author: the envelope is refused (`SealError::Decrypt`) unless `outer.pubkey` is
  `author_pk`, checked before decryption. Shares all six checks with `open_sealed`
  (including the inner id and BIP-340 signature) and returns the identical result.

## [1.0.0-beta.20] — 2026-11-22

### Added (wider-Nostr interop, from feat/upgrade-phase-0-1)

- `gift_wrap_rumor_with_signer` and `gift_wrap_rumor_pair_with_signer`: wrap a caller-built
  unsigned rumor (any NIP-17 kind, with its own tags, so reactions, deletions, replies and
  `imeta` can travel) through the same ADR-2025 envelope as `gift_wrap_with_signer`. The rumor's
  `pubkey` must equal the signer's key, enforced at runtime. Callers remain responsible for the
  rumor's `p` and `e` tags; the forum client restricts `p` to {recipient, self}.

### Added

- `gift_wrap::RumorKind` (`Chat` 14, `Reaction` 7, `Deletion` 5, `File` 15) and
  `UnwrappedGift::rumor_kind()`.

### Changed (wider-Nostr interop)

- `unwrap_gift` and `unwrap_gift_with_signer` accept the four NIP-17 rumor kinds
  instead of only kind 14 (ADR-2027). Any other kind is still refused with the
  same `InvalidKind { expected: 14, .. }` error, which never echoes decrypted
  content. `unwrap_gift_kind` / `unwrap_gift_with_signer_kind` still match
  exactly one caller-chosen kind. Callers that treated "unwrap succeeded" as
  "this is a chat message" must now check `rumor_kind()`.

## [1.0.0-beta.19] - 2026-10-29

### Changed (breaking)

- **RustCrypto 0.14 line:** `k256` 0.14, `elliptic-curve` 0.14, `crypto-bigint` 0.7,
  `signature` 3 (closes RUSTSEC-2026-0387). The public API exposes these types, so callers must be on
  `k256` 0.14 (they cannot mix with 0.13 types):
  - every signing entry point taking or returning `k256::schnorr::SigningKey`/`VerifyingKey`
    (`event::sign_event`, `sign_event_deterministic`, `signing_key_to_upstream`, `keys::signing_key_from_bytes`,
    the `nip98`, `gift_wrap`, `sealed`, `groups`, `deletion`, `calendar`, `kanban` builders);
  - `nip98::Nip98Error::InvalidKey(#[from] k256::schnorr::Error)` now wraps the `signature` 3 error type;
  - with the `did` feature: `did::XOnly::from_public_key`, `to_even_public_key` and `parse_multibase_sec1`
    use `k256::PublicKey` 0.14.
  Behaviour and wire output are unchanged; the existing fixtures pass byte for byte.
- On wasm32 the crate enables `getrandom` 0.4's `wasm_js` feature, which the 0.14 line requires.

### Added

- `tests/bip340_vectors.rs`: the 19 official BIP-340 vectors executed against signing and verification.
- `tests/nip01_vectors.rs`: NIP-01 id/serialisation vectors, sign/verify round trip, cross-check against the
  upstream `nostr` crate (libsecp256k1), tamper rejection.

## [1.0.0-beta.18] - 2026-10-19

### Licence (applies from 1.0.0-beta.18, merged 2026-10-20)

### Changed

- **Licence changed to `MIT OR Apache-2.0`** from `1.0.0-beta.18` onward. Every
  line of this crate was written by DreamLab AI and its agents (94 commits,
  no outside contributor; provenance checked 2026-10-12), so the change is
  the rights holder's. Versions `<= 1.0.0-beta.17` remain `AGPL-3.0-only` as
  published (beta.16 and beta.17 shipped under AGPL before this merge); nothing already released changes licence. The rest of the
  `nostr-rust-forum` workspace (workers, clients, server) stays AGPL-3.0-only.
- **`did` module is now behind an off-by-default `did` feature.** It wraps
  `solid_pod_rs::did_nostr_types`, and `solid-pod-rs` is AGPL-3.0-only; a
  build with `did` enabled is therefore AGPL as a combined work and must be
  treated as such. Default features pull no copyleft dependency. In-workspace
  dependants (`bbs-client`, `pod-worker`, `auth-worker`) enable the feature
  explicitly and are unchanged in behaviour.

### Why

- Lets permissive consumers (the Ontomark toolchain's governance verbs,
  Agentbox, the Obsidian plugin) depend on the Nostr primitives directly
  without inheriting AGPL, while keeping the DID path and the forum itself
  copyleft.


### Changed

- **`unwrap_gift*` and `unwrap_gift_with_signer*` verify the outer kind-1059 before decrypting**
  (ADR-2025). A wrap whose own id or signature does not verify is refused as the new
  `GiftWrapError::WrapVerification` / `SignerGiftWrapError::WrapVerification`. The wrap key is a
  throwaway, so this is a shape check; seal verification and the `rumor.pubkey == seal.pubkey`
  binding are unchanged. Every wrap a relay running `verify_event_strict` on ingest has stored
  already passes. **API note:** both enums gain a variant and are not `#[non_exhaustive]`, so an
  exhaustive `match` outside this workspace needs a new arm.
- **Unwrap errors are fixed strings.** `Decryption`, `ParseError` and `Serialization` payloads
  name the layer (`gift wrap layer`, `seal layer`, `seal JSON malformed`, `rumor JSON malformed`,
  `NIP-04 layer`) instead of carrying serde's or the cipher's message; serde quotes offending values, so
  the old text could echo decrypted bytes into a caller's log. `Signer` still carries the
  backend's text. A rumor carrying a `sig` is still accepted and the field ignored, on purpose:
  see ADR-2025 for why refusing it would risk stored DMs.

## [1.0.0-beta.17] - 2026-10-18

### Changed

- **`solid-pod-rs` is a caret range, now `0.5.0-alpha.14`.** beta.16 pinned
  `=0.5.0-alpha.13`, so a consumer could not take a newer solid-pod-rs alpha,
  including a security release, without a new nostr-bbs-core. The range lets
  the consumer's `cargo update` move it (estate register ER-35). alpha.14
  carries the MCP skill pay-per-read fix, hardened git spawns, Solid-OIDC
  `aud`/`kid` binding and case-folded path guards.

## [1.0.0-beta.4] - 2026-07-03 (closeout — did-doc canonicalisation gate)

### Changed

- **DID:nostr conformance re-canonicalised to ADR-125.** The
  `did-doc-conformance.json` fixture and its JSON Schema were replaced with the
  byte-identical canonical Multikey document, matching the upstream
  `solid-pod-rs` CID v1.0 migration. The superseded 2019-suite / `publicKeyHex`
  vectors are dropped and the `did_doc_load_and_validate` reference-vector gate
  minimum is aligned from 9 to 7 vectors, so the gate now matches the
  canonical fixture rather than failing on the retired vectors. Fixture
  checksums were regenerated and the sync manifest repointed.
- **`solid-pod-rs` dependency advanced `0.5.0-alpha.3` -> `0.5.0-alpha.4`**
  (workspace pin) — the closeout security release. The `core`-feature surface
  consumed by this crate (`did_nostr_types`, WebID/DID rendering) is unchanged
  between the two upstream versions; the bump carries the hardened upstream
  through to the forum.

### Notes

- Publishing `1.0.0-beta.4` requires `solid-pod-rs 0.5.0-alpha.4` to be live on
  crates.io first (it is published as part of the same closeout release train).
