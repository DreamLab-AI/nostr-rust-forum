---
id: ADR-2040
title: Removal from an encrypted zone owes a key rotation; the relay registers epochs and an admin browser discharges the debt
date: 2026-11-30
decision_status: accepted
implementation_status: complete
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: "28d7454 (the base this change was verified on)"
owner: jjohare
review_trigger: ZONE_GROUPS_ENABLED being turned on (ADR-2028); a zone with more than 1,000 key holders; a deployment whose admins all sign with NIP-07; any decision to adopt MLS for zones; a second path that removes read access without passing through the debt writer
repo: nostr-rust-forum
evidence_class: source+test
acceptance_boundary: Unit tests cover the SQL on SQLite, the pure decisions on the relay and client sides, and the configuration projection. It is switched off by default and the DreamLab deployment does not switch it on, so activation is inactive. Not established - a run against a live D1 database or in a browser.
---

# ADR-2040 — Removal from an encrypted zone owes a key rotation

> Owner decision, 2 January 2027: accepted without the lost-device clause of decision 3, which is withdrawn; its text is kept. A device revoke therefore owes no rotation.

## Context

- Rotation is manual: one admin button (`forum-client/src/admin/zone_encryption.rs:454`, `:605`; ADR-2016).
- Removal edits the whitelist (`relay-worker/src/user_admin.rs:298`, `whitelist.rs:602`) and nothing on the key
  side. The relay stops serving the member (`relay_do/nip_handlers.rs:2718`), but they keep every key they were
  granted, and new posts go on being encrypted to a key they hold until an admin remembers to rotate.
- With `ZONE_GROUPS_ENABLED` off (live) the relay knows no epochs: `is_zone_ciphertext` (`zone_config.rs:238`)
  checks shape only. ADR-2028's hard blocker asks for an admin path that registers the epoch number.
- Marmot / MLS was evaluated on 2026-11-30 and rejected as the zone core: joiners get no earlier history, inner
  events are unsigned, and authority sits with key-holding leaves. The forum closes this gap itself.
- Cost is no constraint: a 1,000-member rotation is about 0.33 s of CPU and 2.2 MB, measured natively; about
  two minutes of wall clock at the client send limit (`client-core/src/relay.rs:47`).

## Decision

1. **A removal owes a rotation.** When a pubkey stops being able to read an encrypted zone, the relay records a
   rotation debt for that zone. The debt is written on mutation paths only, never per event (ADR-2018).

2. **Paths that owe.** Whitelist row delete; a cohort revoke that leaves no cohort satisfying the zone's
   `required_cohorts` (compared before and after, in the same mutation); `is_admin` cleared, for zones the
   pubkey read only as an admin; whitelist reset (`whitelist.rs:522`), which owes every encrypted zone; removal
   of a bridge or agent identity, which is a cohort revoke. The auth worker also clears the admin flag
   (`auth-worker/src/admins.rs:240`) but cannot evaluate zones, so it queues the demotion and the relay turns
   the queue into debt on its cron pass and on the admin list and claim calls. A change to `ZONE_CONFIG` has
   no mutation path, so the relay stores a per-zone fingerprint of `required_cohorts` and `agent_keys` and the
   cron pass owes a rotation when it changes in either direction; an admin dismisses the debt if the change
   only widened access. Nothing writes `whitelist.expires_at`, so no sweep covers it.

3. **Paths that do not owe.** Adding cohorts, trust-level changes, suspend and silence (write gates only), and
   device revoke unless the owner marks the device lost. *(Withdrawn 2 January 2027: "unless the owner marks the device lost".)*

4. **The relay registers epochs.** A rotation starts with an admin NIP-98 claim on the zone. The relay assigns
   the epoch number, records it with the new epoch public key, and never reissues a number: an abandoned claim
   is skipped and the next claimer gets the following number. One claim per zone may be live; it is kept alive
   by heartbeat, not by a fixed expiry. A live claim is not displaced by anyone, including the same admin
   claiming from another tab or device with a different key: that claim is refused until the first lapses. This endpoint is ADR-2028 Phase 4 step 4, built once and used by both.

5. **Order inside a rotation.** The admin browser persists the new key, grants it to itself and the other
   admins, then grants to members, then reports completion. A rotation is resumed only by a device that holds
   that epoch's secret; any other device starts a new epoch.

6. **Removed pubkeys are excluded by name.** The debt carries the removed pubkeys, and the discharging browser
   subtracts them from its grant targets whatever the relay roster says, extending auto-grant's rule that the
   roster never widens key holders.

7. **Completion is sequence-checked.** A claim carries the debt's sequence number. The relay clears the debt
   only if no later removal has arrived; otherwise the debt stands and a further rotation is owed.

8. **Who discharges.** An admin browser that holds the zone's newest key and a local signer rotates without
   being asked: in the removing admin's session where possible, otherwise in the sign-in sweep that auto-grant
   already runs. A NIP-07 admin is shown the debt and asked. An admin can dismiss a debt with a recorded reason,
   since the relay cannot know whether the removed pubkey ever held a key.

9. **Demoted admins.** Clearing `is_admin` cancels any claim that admin holds.

10. **While a debt is open.** Members' clients show "key rotation pending" for the zone. The flag is a per-zone
    boolean served only to that zone's readers and never appears in NIP-11. Removed pubkeys are readable by
    admins only. Per-zone `rotate_on_removal` is `owed` (default: posting continues) or `freeze` (after a grace
    period the relay refuses every kind-42 in the zone until the rotation completes, from a per-zone flag held
    in the existing 60-second memo).

11. **Stale epochs.** Ten minutes after a registered epoch completes, the relay refuses a `zk` naming an earlier
    epoch of that zone, on posts, comments and encrypted kanban events. This protects against honest clients
    that are behind, not against a member who leaks plaintext.

12. **Off by default, and never in the way.** Everything above runs only when `ZONE_ROTATION_ENABLED` is exactly
    `"true"` on the relay and auth workers. Off, the removal handlers run the statements they ran before, the
    cron pass does nothing, the gates are skipped and the endpoints answer 404; only the empty tables are
    created. On, a debt write runs after the removal and its failure never fails or undoes the removal, and
    both gates admit the post when rotation state cannot be read.

13. **Not changed.** No forward secrecy within an epoch. Earlier epochs stay readable by whoever holds them.
    History is not re-encrypted. Newcomers still receive earlier epochs by default.

## Consequences

- The time a removed member's key stays current drops from "until an admin remembers" to "until an admin with a
  local signer next opens the forum", and to the grace period where `freeze` is set.
- The relay gains an epoch registry while `ZONE_GROUPS_ENABLED` is off, which closes ADR-2028's hard blocker
  rather than adding a second bookkeeping layer. ADR-2028 must be amended to cite this record for step 4.
- New relay state: a debt table, a claim table and a per-zone config fingerprint. New admin endpoints: claim,
  heartbeat, complete, dismiss. None is read per event.
- A deployment whose admins all use NIP-07 never discharges a debt automatically; the pending notice stays up
  until one of them acts. `freeze` in such a deployment can leave a zone read-only for a long time.
- A zone reset owes a rotation in every encrypted zone at once.
- The removed-pubkey list is a record of who left which zone and when. It is admin-only and should be deleted
  when the debt is cleared.
- ADR-2016 "Membership changes" stops being true as written and is amended; its MLS review trigger is discharged
  by the evaluation cited in Context. `docs/IDENTITY-keys-and-trust.md` owns the key-lifecycle change and
  `docs/BASELINE-architecture.md` the tables and endpoints, both updated when this record is accepted.
- Known limits of the implementation, all with the switches on:
  - one member the browser cannot reach blocks completion of a rotation;
  - a NIP-07 admin is asked to sign a heartbeat every 30 seconds during a rotation, and an unanswered prompt
    for 75 seconds ends it;
  - a debt whose removal is written and whose isolate dies before the debt write is lost;
  - an abandoned claim (epoch mismatch on resume, or a local store failure after the claim) blocks the zone
    for 90 seconds, because there is no release endpoint;
  - the removed list is capped at 5,000 per zone; beyond that the admin is warned, exclusions past the cap are
    not applied, and completion still clears them;
  - once a debt clears, removed pubkeys are no longer excluded by name;
  - the config fingerprint owes a rotation on widening as well as narrowing (dismissable);
  - operator tools that write admin kind-42 events into an encrypted zone (`nostr-bbs-zone-migrate`) meet the
    freeze and superseded-epoch gates;
  - the three switches must be enabled together, workers first: relay on with client off records debts that
    nothing clears.
- Unresolved, to settle before acceptance: the default grace period for `freeze`; whether a lost device owes a
  rotation in every zone its owner reads; whether clients drop a demoted admin's grants promptly enough for
  decision 9 to hold.

## Verification

Implemented in the change that adds this record, and switched off (decision 12). Checked on that tree: unit tests for the seven affected crates, `cargo check --workspace
--target wasm32-unknown-unknown`, `cargo clippy -D warnings` and `cargo fmt --check`. The tests cover SQL text
run against SQLite, the pure decisions on both sides, and config projection; a test asserts that an existing
`ZONE_CONFIG` projects byte for byte as before.

A code review of the full diff looked first for any change in behaviour with the switches absent and found
none. It then found faults with the switches on, in how browser and relay agree that a claim is still held;
those were fixed (a failed probe no longer means off, a lost rotation's key cannot be granted outside the
registry, a live claim is not displaced by its own admin, completion reports 409 when it did not apply, a
queued demotion is consumed once). The review did not read the new test bodies.

Not verified: nothing has run against a live D1 database or in a real browser, and the switches have never
been on in any deployment. The lazy table repair assumes D1 reports a missing table as "no such table", which
was not observed. Timing figures in Context come from a native harness over `nostr-bbs-core` (Intel Xeon Gold
6154, release build) that is not committed.

## Amendment 2026-12-22 — Which values switch it on

Decision 12 says exactly `"true"`. In the relay and auth workers `ZONE_ROTATION_ENABLED` is read by the parser that the
workers' on/off variables share (`nostr_bbs_core::switches`), so `1`, `yes`, `on` and `enabled` switch it on too, in any
case. The clients take only exactly `"true"`. It is off when it is not set, and a value that is neither on nor off
counts as off and logs `unclear_setting`.

## Note, 2026-12-28: what a removed member keeps while this record is inactive

Read at `3edb9955` for an external review ([record](../audit/external-review-2026-12-28.md)); nothing was built or run.
No status changes.

- The templates ship `ZONE_ROTATION_ENABLED = "false"` (relay `wrangler.toml:79`, auth worker `wrangler.toml:66`). With it
  off a removal reads no scope and records no debt (`relay-worker/src/user_admin.rs:359-369`; `whitelist.rs:399`, `:468`,
  `:606`, `:698`), the rotation routes answer 404 (`lib.rs:961`) and the cron pass does nothing (`zone_rotation.rs:1352`).
- A removed member keeps every zone key they were granted. Those keys read the zone's earlier posts from any copy the
  member holds. They also read its later posts, which go on being encrypted to the same key until an admin rotates it by
  hand.
- The relay's read gate is the only barrier to those later posts: it stops serving the member (`zone_config.rs:500`
  `can_read`, `relay_do/nip_handlers.rs:3464` `zone_read_permitted`). Ciphertext that reaches them any other way is
  readable.
- This adds to KF-16 (`docs/security/known-findings.md`): a member delete with `delete_events` removes what the member's
  own key signed, except their governance events that have taken effect (`… AND NOT governance_taken_effect`,
  `relay-worker/src/governance_evidence.rs:228`), and leaves what their device keys signed.
- The order of enabling is the one in Consequences and in the relay template: the relay worker, the auth worker, then the
  client. A relay that is on with a client that is off records debts that nothing clears.
