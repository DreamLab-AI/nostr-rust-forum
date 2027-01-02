---
id: ADR-2028
title: Zones adopt the NIP-171 key plane and ticket format; board transport stays signed kind 42; one owner per zone
date: 2026-10-20
decision_status: proposed
implementation_status: partial
activation_status: inactive
supersedes: [ADR-2026]
superseded_by: []
verified_commit: fd31193 (source presence of Phase 4 steps 1 to 3 behind ZONE_GROUPS_ENABLED, read 2026-11-22; tests not run)
owner: DreamLab-AI/nostr-rust-forum maintainers
review_trigger: NIP-171 merging or changing its derivation; a zone owner leaving; a request to open a zone to Anagram or nostr.chat members; any proposal to move zone posts off kind 42
repo: nostr-rust-forum
---

# ADR-2028 — Zones adopt the NIP-171 key plane and ticket format; board transport stays signed kind 42; one owner per zone

> Owner decision, 2 January 2027: parked. The record stays proposed and nothing further is built until it is taken up again.

## Context

`docs/interop/zone-redesign-and-lossy-reset-2026-10-20.md` compared our ADR-2016 zones with the
two group designs in the nostr.chat cluster. Iris's double-ratchet groups use unsigned rumors over
pairwise sessions and remove relay moderation and signed provenance; they do not fit a board.
Anagram's NIP-171 epoch-ticketed groups are structurally our zones, with a standard ticket, a
group identity per zone, and the per-group recovery master that [ADR-2026](../archive/adr/ADR-2026-zone-key-recovery-master.md) proposed and could not
finish because concurrent rotations collided. NIP-171's random per-rotation revision resolves
that, and our single relay can enforce one key per zone and epoch, which the draft cannot promise
across relays.

Production holds [figure recorded privately] zone-encrypted posts across [figure recorded privately] zones, [figure recorded privately] of them already sealed under
ADR-2017, and the epoch secrets live only in admin browsers. Posts encrypted from the start are
signed over their ciphertext, so re-sealing them is impossible; the ADR-2017 migrator refuses an
inner event that carries `zk`.

## Decision

> Note 2026-11-22: `implementation_status` moves from `none` to `partial`. Phase 4 steps 1 to 3 are on `main`, flagged
> off: `7df61ae` (Phase 4, NIP-171 zone key plane) is an ancestor of `main` through the `a80c572` merge. Present in source:
> the NIP-171 derivation with the draft's test vector (`crates/nostr-bbs-forum-client/src/zone_crypto/nip171.rs`),
> kind 1014 tickets beside the 21453 grant path (`crates/nostr-bbs-forum-client/src/zone_crypto/tickets.rs`), and the
> relay's zone-group binding and first-write epoch uniqueness (`crates/nostr-bbs-relay-worker/src/zone_groups.rs`,
> `migrations/0014_zone_epoch_keys.sql`). The relay reads `ZONE_GROUPS_ENABLED` as a worker var and the forum client from
> `window.__ENV__`, both only on the exact string `"true"`; no wrangler template in this repository declares it, so it is
> off. The hard blocker below is still open (the relay comment at `relay_do/nip_handlers.rs:1571` records that a cohort
> member can still first-write-win future epochs), so the owner-only epoch binding of step 4 has not landed; this note does
> not establish the state of the rest of step 4.
> `decision_status` stays `proposed` and `activation_status` `inactive`. Checked by reading source at `fd31193`; no test
> was run for this note.

Proposed:

1. **Key plane.** Per-zone group identity keypair; epoch keys derived per NIP-171 from a 12-word
   recovery master (BIP-39, PBKDF2, HKDF-SHA256, salt `nip171/group-recovery/v1`, info
   `epoch/<n>/<revision>/<counter>`, random revision per rotation, scalar rejection via
   `k256::SecretKey::from_slice`); group-signed, NIP-44 self-encrypted kind 30078 recovery
   records chained by parent. Composition of `bip39`, `hkdf`, `sha2`, `k256` and `nostr` only.
   The code lives in the unpublished forum-client crate until NIP-171 merges; nothing of the draft
   ticket or record format ships in `nostr-bbs-core`.
2. **Tickets.** `kind:1014`, sealed by the group identity, gift-wrapped to the member, replaces
   rumor kind 21453. The forum client, `nostr-bbs-zone-migrate` grant fetch and the agentbox
   zone-key module read 1014 before issuance switches; 21453 issuance stops one release later.
3. **Legacy epochs are imported.** Each zone's existing random epoch keys go into one
   project-private kind 30078 record under its own `d` namespace, group-signed and NIP-44
   self-encrypted, outside the recovery chain. Written by a person who holds every legacy key and
   the master. No re-sealing.
4. **Binding.** Zone to group pubkey is bound in `ZONE_CONFIG` and served by the relay. The `zk`
   tag may carry the group pubkey as a fifth element as a hint; readers check it against the
   binding and never trust it alone.
5. **Transport.** Board posts and kanban stay signed kind 42, 30301 and 30302 with `zk`
   encryption. Relay zone gate, ban gate, channel scoping, threads and sealed history are
   unchanged.
6. **Epoch numbering.** One number space per zone. Genesis epoch 0 is record-only; the first live
   derived epoch is n+1 after legacy n. The client store is keyed by zone, group pubkey, epoch and
   pubkey and refuses to send while two keys claim an epoch. The relay refuses a `zk` whose pubkey
   differs from the first stored for that zone and epoch.
7. **Ownership.** One owner per zone holds the master and group identity. Auto-grant runs only in
   the owner's browser. Other admins keep moderation and cohort rights. Owner change is a re-key:
   new master, new identity, new tickets. History for a new member comes from the imported-epoch
   record and the current ticket. Owner backup per the draft, kind 30078 self-encrypted to the
   owner, plus a printed copy.
8. **Anagram-visible mode**, per-zone opt-in, off by default: zone chat additionally as NIP-171
   kind 14 rumors to the epoch pubkey with `h`, `epoch`, `invited_at`, `invitation_proof`. Relay:
   admin-maintained recipient-only set of current epoch pubkeys, never the author whitelist or
   environment config; a cohort read rule so no member authenticates as the epoch key; explicit
   note that kind 1059 is outside the ban gate (superseded on 2026-12-27: a sanction holds for it, ADR-2055). Core: a rumor parse path that keeps the signature,
   a recorded departure from NIP-59. The group identity pubkey is never an author; a bare kind
   1014 from any whitelisted author is refused.
9. **Not adopted.** Iris sender-key groups for the board. Reconsider for the agent mesh only.

## Consequences

- Zone history becomes recoverable from the mnemonic plus the relay, including legacy epochs,
  retiring the standing risk that a lost admin browser loses three zones.
- No forward secrecy within an epoch and none against master compromise; a master holder cannot
  be revoked by rotation. Stated to zone owners in the UI.
- The project-private grant kind disappears in favour of a published draft format; message
  transport for the board remains ours, so Anagram reads a zone only in the opt-in mode and never
  the kanban.
- ADR-2016 history grants (earlier epochs sent to new members) are replaced by the imported-epoch
  record. ADR-2016 and ADR-2017 are amended; ADR-2026 is superseded. IDENTITY invariants on grant
  acceptance ("seal author is admin") change to "seal author is the zone's bound group identity".

## Verification

> Note 2026-11-22: "None: no implementation" below predates Phase 4; see the 2026-11-22 note under Decision for what
> is on `main`. Whether each adoption test listed here exists and passes was not checked for that note.

None: no implementation. Adoption requires, in order: the NIP-171 test vector green in the client
crate; a relay test that a `zk` with a second pubkey for a stored zone and epoch is refused; a
client test that a ticket sealed by a key other than the bound group identity is rejected even
when the `zk` hint names that key; a test that a derived epoch below the legacy maximum is never
selected for writing; one zone migrated end to end on a scratch deployment with the L0 export
taken first and the event-tag count compared after.

## Amendment (ADR-2029, proposed)

In the `room` deployment profile, decision 8's Anagram-visible kind-14 transport is the only
private transport, there is no `zk`-tagged kind 9, and the kind-42 zone gate of decision 5 does
not exist. `ZONE_CONFIG` cohorts, the zone-to-group binding of decision 4 and `zk`-encrypted
kanban and calendar remain in both profiles. The DreamLab board, on the `forum` profile, is
unaffected.

## Operator decisions recorded during Phase 4 (2026-10-20)

- **Zone owners (decision 7).** The operator owns all three live zones. One recovery master per
  zone, generated in the operator's browser, backed up per the draft's owner-backup record and on
  paper. Other admins keep moderation and cohort rights and do not issue tickets. This matches the
  current reality that the operator's browser holds every zone's epoch secrets.
- **Cutover (landing section of the Phase 2 design).** Thirty days after Phase 4 is deployed to
  the live board, the relay stops admitting the legacy shapes: rumor kind 21453 grants, grants
  addressed to identity keys, and random (non-derived) epoch keys. Members whose client logged in
  during the window crossed automatically. A member who did not needs one admin action: the owner
  issues a ticket to their registered inbox key, with history from the imported-epoch record. The
  removal release that deletes the dual paths follows the cutover. The exact date is written here
  on the day Phase 4 deploys.
- **Status.** Phase 4 steps 1 to 3 (derivation with the draft's test vector, relay binding and
  epoch uniqueness, tickets beside 21453) are being implemented flagged off under
  `ZONE_GROUPS_ENABLED`. Step 4, the per-zone migration, begins with the smallest zone and only
  after the Phase 0 export and a dry run.

## Hard blocker before `ZONE_GROUPS_ENABLED` is turned on (recorded 2026-10-20)

> Note 2026-12-21: this section is out of date; read it with this note. **The gate now consults the owner's registry.**
> Commit `3537801d` made `zone_group_gate` read ADR-2040's `zone_epoch_registry` before `zone_epoch_keys`: a registered
> epoch takes only its registered key, whatever a member wrote first, and an unregistered epoch above the zone's highest
> registered one plus one is refused (`zone_groups.rs`, tests `an_unregistered_epoch_beyond_current_plus_one_is_refused`
> and `a_squatted_epoch_cannot_block_rotation`). The permanent block described below can no longer happen.
> **What still stands between this and turning the flag on:** (1) the epochs a zone already has must be recorded in the
> registry first. Without that, every epoch above 1 of an existing zone is refused, and epoch 1 goes to whoever names a
> key for it. The admin route is built and has not been run anywhere (see "Existing epochs and early tickets" at the
> end); (2) the next epoch, highest plus one, is still first-writer until the owner's rotation registers it, after which
> the owner's key wins; (3) the owner tooling of Phase 4 step 4 is still unbuilt. `ZONE_GROUPS_ENABLED` stays off.

> Note 2026-11-30: the admin path that carries the epoch number now exists as ADR-2040's claim
> endpoint (`POST /api/admin/zone-rotation/claim`, flagged off). It registers epochs in its own
> table; `zone_group_gate` still reads `zone_epoch_keys` and is unchanged, so this blocker stays
> open until that gate is pointed at the registry and existing epochs are back-registered.

The relay's one-key-per-`(zone, epoch)` binding (decision 6) must be established only by the
zone owner through an authenticated admin path that carries the epoch NUMBER, not by member
`zk` traffic. As built in Phase 4 (flagged off), the binding is first-write-wins over any
member's `zk` tag, so a cohort member can claim future epochs `current+1..` with junk pubkeys
and permanently block the owner's later rotations (`zone_epoch_keys` has no delete path except
the admin reset added as defence-in-depth). The real fix is part of the owner tooling (Phase 4
step 4): add an `epoch` column to the admin epoch-registration, have the relay accept a member
`zk` at epoch E only when the owner has registered epoch E's key, and bound claimable epochs to
`current+1`. `ZONE_GROUPS_ENABLED` MUST NOT be enabled on any deployment until that lands. Until
then the flag stays off and the squat is unreachable (the gate only runs with the flag on).

> Note 2026-11-24: a second prerequisite, from the security re-review of kit PR #95, recorded as KF-34 in
> `docs/security/known-findings.md`. A ticket whose signer the session's bindings bind to no zone
> (`TicketVerdict::Unbound`, `crates/nostr-bbs-forum-client/src/zone_crypto/tickets.rs:580`) is left unmarked without
> holding the grant backlog, so a forged ticket cannot force a full walk every session; but a genuine ticket whose
> binding becomes visible only later (a Hidden zone omitted from NIP-11, a stale cache, a binding published after the
> ticket) is then lost on a warm device. Before `ZONE_GROUPS_ENABLED` is turned on, Unbound ticket wraps must be kept
> (a small capped per-owner store) and re-judged when bindings load. Not live: the flag defaults off and the owner
> flow has no caller. No front-matter status changes.

Interim defence-in-depth shipped flagged-off: a per-event cap on honoured `zk` tags, and an
admin reset path for `zone_epoch_keys`.

## Owner ruling (2026-12-20)

Upgrade phases 0 to 4 (merged into `main` at `a80c572`; deployment steps in `docs/runbooks/deploy-phase-0-4.md`) stay switched off by decision of the owner on 2026-12-20. The flags that carry them remain off in every template: `RECIPIENT_KEYS_ENABLED` (Phase 2 inbox keys and the Phase 3 NIP-17 overlay, ADR-2027) and `ZONE_GROUPS_ENABLED` (the Phase 4 NIP-171 zone key plane, ADR-2028), both `"false"` in the relay worker's `wrangler.toml` and `RECIPIENT_KEYS_ENABLED` also in the auth worker's. Applying migrations `0012` to `0014` to the live databases, and any deployment that switches a phase on, are not decided and await the owner. This note changes no status field.

## Existing epochs and early tickets (2026-12-21)

Two prerequisites of `ZONE_GROUPS_ENABLED` are built. Both do nothing while the flags are off, neither has been run
against a deployment, and no header field changes.

- **Recording the epochs that already exist.** `POST /api/admin/zone-rotation/record` takes
  `{"zone", "epochs": [{"epoch", "pubkey"}], "apply"}` from an admin and writes them to `zone_epoch_registry` with the
  state `recorded`. Without `"apply": true` it answers what it would write. It never replaces a registered key, never
  records an epoch above one the registry handed out, refuses a key registered elsewhere, and records a list whole or
  not at all. It takes no key from `zone_epoch_keys`, which holds whatever a member named first. The state is a new
  value in an existing column: there is no schema change, and the superseded-epoch gate, the claim flow and the listing
  ignore it, so recording history refuses no post. The route exists only with `ZONE_ROTATION_ENABLED` on. Steps:
  `docs/runbooks/deploy-phase-0-4.md`, "Recording the epochs that already exist".
- **Tickets that arrive before their binding (KF-34).** The client keeps the wrap of a ticket whose signer no binding
  names, still encrypted, and judges it again at the next sign-in with that session's bindings
  (`crates/nostr-bbs-client-core/src/zone_crypto/unbound_tickets.rs`; the path `nostr-bbs-forum-client/src/zone_crypto`
  in the notes above has moved there). At most 64 are kept per identity, 16 KiB each. When full, the signer with the
  most entries loses its lowest epoch, so one forging key displaces only its own. A flood from many keys that arrives
  before the genuine ticket can still keep it out, which leaves that ticket where every one was before.
