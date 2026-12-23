---
id: ADR-2027
title: Reach the nostr.chat cluster by NIP-17 routing changes only; keep NIP-28 channels; consume, never port, the double ratchet
date: 2026-10-20
decision_status: accepted
implementation_status: partial
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: fd31193 (source presence of decisions 1 and 2 behind RECIPIENT_KEYS_ENABLED, read 2026-11-22; tests not run)
owner: DreamLab-AI/nostr-rust-forum maintainers
review_trigger: A member asking to DM a nostr.chat or Iris user; nostr-double-ratchet reaching a stable minor; any proposal to move public channels off kind 42
repo: nostr-rust-forum
---

# ADR-2027 — Reach the nostr.chat cluster by NIP-17 routing changes only; keep NIP-28 channels; consume, never port, the double ratchet

## Context

`docs/interop/nostr-chat-interop-assessment-2026-10-20.md` compared the deployed board against the
nostr.chat interoperability profile and the Nostr Double Ratchet draft. Our NIP-17 gift wraps are
wire-compatible with the profile; what blocks interop is that DM-relay lists and DMs are published
only to our relay, and that rumor kinds other than 14 are dropped. Public rooms use incompatible
kinds on both sides. The ratchet is a published Rust crate using NIP-44 v2 from the `nostr` crate
plus HKDF-SHA256 from RustCrypto, with no cipher code of its own; a port
would mean maintaining our own ratchet. A full D1 export and a Time Travel bookmark were confirmed
on the production databases, so the board can be backed up without a reset.

## Decision

> Note 2026-11-20: the inbox-key relay change in decision 2 is on `main`. `8038b54` (Phase 2, flagged off) and `2047c1b` (inbox-key attestation) are ancestors of `main` since the `integrate/phase-0-1` merge (`2e8006b`); the relay side is in `crates/nostr-bbs-relay-worker/src/relay_do/nip_handlers.rs` (inbox-key resolution at `:2332`, subscription keys at `:2161`) and the flag is `RECIPIENT_KEYS_ENABLED = "false"` (`crates/nostr-bbs-auth-worker/wrangler.toml:70`). The index row (`implementation partial`, `activation inactive`) is still right: decision 1 (the NIP-17 overlay, Phase 3) is not built and nothing is switched on.

> Note 2026-11-22: the 2026-11-20 note above is wrong about decision 1. The Phase 3 NIP-17 overlay is on `main`: `36b7272`
> (Phase 3, flagged off) is an ancestor of `main` through the `a80c572` merge. Its source is
> `crates/nostr-bbs-forum-client/src/dm/routing.rs` (kind 10050, falling back to 10002),
> `crates/nostr-bbs-forum-client/src/zone_crypto/public_inbox.rs` (the `public_inbox` opt-in),
> `crates/nostr-bbs-forum-client/src/dm/requests.rs` (the requests inbox) and the consent text in
> `crates/nostr-bbs-forum-client/src/pages/settings.rs` (`CONSENT_TITLE`, `CONSENT_CONFIRM`). All of it is behind
> `RECIPIENT_KEYS_ENABLED`, which every reader enables only on the exact string `"true"` and which the auth-worker
> template sets `"false"`. `implementation_status: partial` still holds, because decision 4 (the double ratchet) is
> deliberately not adopted yet; `activation_status: inactive` holds because the flag is off. Checked by reading source at
> `fd31193`; the tests named under Verification were not run for this note.

Proposed:

1. **Option C, NIP-17 overlay.** Resolve the recipient's kind 10050 (fallback 10002) and publish
   each wrap to those relays as well as ours, except that a non-member recipient's copy skips our
   relay, whose recipient gate would refuse it. Publish members' 10050 and 10002 to the public
   indexers only behind an explicit per-member `public_inbox` opt-in, default off. Accept rumor
   kinds 7 (reaction), 5 (deletion) and 15 (file message, received only) on receive; add
   `["e", id, "", "reply"]` and `imeta` on send. Add a requests inbox per profile section 8.1.
   Wire format of rumor, seal, wrap and the `zk` tag is unchanged.
2. **Before any opt-in ships**, zone-key grants (rumor kind 21453) and the agentbox session mirror
   move to their own inbox keys, so a member's other NIP-17 client cannot decrypt them. This
   changes how grants are addressed and requires a relay change first: the gift-wrap gate checks
   the raw `p` key against the whitelist with no device-to-owner lookup (`nip_handlers.rs:1139-1143`),
   so inbox keys must be resolved to their owner, whitelisted or ingress-declared. The inbox key
   needs a cross-device home. Grants already addressed to identity keys remain readable by other
   clients until the subscription changes.
3. **Public channels stay NIP-28 kind 40/41/42.** Option B (kind 34550 + kind 9) is rejected: the
   kind sits inside the signed id, re-signing loses provenance, kind 9 is not ban-gated, and the
   zone gate and sealed history key on kind 42. Option A (a bridge key mirroring unencrypted
   channels) is deferred until a reach requirement exists.
4. **The double ratchet is consumed, not ported, and not yet.** When adopted: depend on
   `nostr-double-ratchet` pinned exact in the unpublished client crate, write our own IndexedDB
   session store, use the `Signer` trait only for the owner-signed kind 37368 roster, generate the
   device key locally and never from the identity key. Preconditions: a stable upstream minor, and a
   relay admission lane keyed on the AUTH'd session principal, because kind 1060 is signed by a
   fresh key each step and carries no recipient tag the whitelist can read. It stays off the agent
   mesh; IS-Envelope remains inside gift wraps.
5. **No reset.** The disaster-recovery runbook in the assessment's section 6 is written and one
   restore into a scratch D1 is exercised before step 1 ships.

## Consequences

- A nostr.chat user can DM an opted-in member and receive replies; nothing a member has not opted
  into leaves our relay.
- Membership of opted-in members becomes visible on the public indexers. The opt-in text must say so.
- Our relay keeps gating inbound wraps on recipient; outbound to foreign relays never consults the
  whitelist. ADR-2023 push wakes a member for an outsider's DM, which is the intended behaviour of
  an open inbox.
- IDENTITY invariant 4 and the baseline's admission citation (`nip_handlers.rs:1135`, not
  `:103-110`) are amended in the same change as step 1.
- Blossom media and Negentropy sync have no counterpart and are not planned.

## Verification

> Note 2026-11-22: "None: no implementation" below predates Phase 3. Decisions 1 and 2 are present on `main` behind
> `RECIPIENT_KEYS_ENABLED` (see the 2026-11-22 note under Decision); whether each adoption test listed here exists and
> passes was not checked for this note.

None: no implementation. Adoption requires a test that a wrap published to a foreign relay is
byte-identical to the one published to ours, a test that a kind 21453 grant is never addressed to a
`public_inbox` key, a relay test that an outsider's AUTH plus a wrap to a non-member is still
refused, a relay test that a wrap to a registered inbox key of a member is admitted, and one
exercised D1 restore with the `event_tags` count compared before and after.

## Acceptance record (2026-10-20)

Accepted by the operator on 2026-10-20 after Phase 2 (private inbox keys, `docs/interop/phase-2-inbox-keys-design-2026-10-20.md`)
landed flagged off. Decision 2's precondition is met in code. Phase 3 implements decision 1 behind
the existing `RECIPIENT_KEYS_ENABLED` flag, with the `public_inbox` opt-in off by default and
gated on a registered inbox key and a finished grant cleanup. The consent text shown at the moment
of opting in is fixed here so that the implementation cannot soften it:

> **Make your inbox public?**
> Your membership of this board becomes publicly visible: a record naming this relay is published
> to the Nostr indexers under your key, and anyone can look it up. Anyone on Nostr can then send you
> direct messages here, including people who are not members. Push notifications will wake you for
> those messages. Your posts stay as private as they are now. You can turn this off later, but the
> published record may already have been copied.
> Button: **Make my inbox public**. Secondary: **Not now**.

The same words appear in `docs/deployment-profiles.md` and in the settings page, and a test asserts
the settings page renders them verbatim.

## Implementation notes recorded during Phase 3 (2026-10-20)

- **Replying to a non-member exposes the member's IP and timing to relays that recipient chose.**
  This is inherent to decision 1 and is not mitigated by the envelope. The client shows a
  one-time confirmation per recipient naming the relay hosts before the first foreign publish:
  "Replying connects directly to relays chosen by this person. Their operators can see your IP
  address and connection time. Message contents remain encrypted."
- **NIP-65 read-relay fallback.** When a recipient has no kind 10050, the client falls back to the
  read and unmarked entries of their kind 10002, as nostr.chat does (`store.js:1415`). A strict
  reading of NIP-17 disallows this; interoperability with the cluster is the reason for the
  deviation, and it is confined to the DM routing module.
- **Indexer freshness.** Before publishing a merged relay list the client keeps a local baseline of
  the newest list it has seen or published, prompts when the indexers' answer would remove relays
  the baseline holds, and proceeds only when two of the three indexers answer or the baseline
  agrees with a single answer.
- **Unknown membership routes to the main list, not Requests.** A lookup against our auth-worker
  cannot be made to fail by an outsider, and quarantining a member's message during a slow lookup
  was judged the worse failure. The stale-cache window is one session.
- `nostr-bbs-core` 1.0.0-beta.20 adds `gift_wrap_rumor_with_signer` and its pair form so
  reactions, deletions, replies and `imeta` travel through the ADR-2025 envelope; the forum client
  restricts a rumor's `p` tags to the recipient and self.

## Owner ruling (2026-12-20)

Upgrade phases 0 to 4 (merged into `main` at `a80c572`; deployment steps in `docs/runbooks/deploy-phase-0-4.md`) stay switched off by decision of the owner on 2026-12-20. The flags that carry them remain off in every template: `RECIPIENT_KEYS_ENABLED` (Phase 2 inbox keys and the Phase 3 NIP-17 overlay, ADR-2027) and `ZONE_GROUPS_ENABLED` (the Phase 4 NIP-171 zone key plane, ADR-2028), both `"false"` in the relay worker's `wrangler.toml` and `RECIPIENT_KEYS_ENABLED` also in the auth worker's. Applying migrations `0012` to `0014` to the live databases, and any deployment that switches a phase on, are not decided and await the owner. This note changes no status field.

## Adoption tests and restore drill (2026-12-21)

The five things the Verification section asks for now exist and pass. **Nothing is switched on:**
`RECIPIENT_KEYS_ENABLED` is `"false"` in both worker templates and a test holds it there. No header field changes;
turning the overlay on is still the owner's decision.

| Condition | Test |
|---|---|
| A wrap published to a foreign relay is byte-identical to ours | `relay_do/nip17_adoption_tests.rs`, `a_wrap_sent_to_a_foreign_relay_is_byte_identical_to_ours` |
| A 21453 grant is never addressed to a `public_inbox` key | same file, `a_zone_key_grant_is_never_addressed_to_a_public_inbox_key` (one gap, below) |
| An outsider's AUTH plus a wrap to a non-member is refused | same file, `an_authenticated_outsiders_wrap_to_a_non_member_is_refused` |
| A wrap to a member's registered inbox key is admitted | same file, `a_wrap_to_a_members_registered_inbox_key_is_admitted` |
| A restore with `event_tags` compared before and after | `schema_replay_tests/restore_drill.rs`, `a_restore_into_an_empty_database_keeps_every_count_and_tag_row`, with the doubling hazard as its control |

- **How they run.** The recipient gate's decision moved out of the Durable Object into
  `recipient_keys::admit_recipient`, which takes its lookups through a trait. The relay answers them from D1, the tests
  from SQLite with the same statements; the client half is the client's own code. The WebSocket, D1 and a second relay
  are not exercised. The drill is SQLite with the statement order `wrangler d1 export` was seen to use; the rehearsal
  against D1 itself is the one the disaster-recovery runbook records for 2026-10-20.
- **Flag off changes nothing.** `with_the_flag_off_the_gate_is_the_original_rule_and_reads_only_the_whitelist` compares
  the gate with the rule as it stood before inbox keys, over every kind of recipient, and shows that the
  `recipient_keys` table is not read.
- **Fixed on the way.** With the flag on, the relay words a non-member refusal "not registered" where it used to say
  "not whitelisted". The client recognised only the old wording as an expected answer, so a delivered message would have
  been shown as partly failed. It now knows both.
- **Open, before any opt-in ships.** The admin lookup lists unrevoked inbox keys only. A member whose key an admin
  revoked therefore looks like a member who never had one, and the next grant goes to their identity key, which is the
  public key if they opted in. The client already withholds a grant when a reply lists keys and none is usable, so
  listing revoked keys in the reply would close it; the cost is that such a member receives no zone keys until they
  register a new inbox key, which no client does by itself today. Which of the two is wanted is the owner's choice.

## Wording of the confirmation (2026-12-23)

The one-time confirmation described in the Phase 3 notes now ends "The text of your message remains encrypted." instead
of "Message contents remain encrypted." A picture added to a private message is not encrypted. The rest is unchanged.
